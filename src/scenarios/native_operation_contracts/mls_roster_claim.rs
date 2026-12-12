//! G freezes the original H claim in the Add transaction and serves it to members.
use arkret::{ArkretMlsGroup, ArkretMlsIdentity, MlsGovernanceBindingPayload};
use arkret_models_collaboration::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_models_collaboration::events_payloads::MlsGenesisCreatorLeafAuthority;
use arkret_models_collaboration::mls_roster_authority::{
    MlsRosterAuthorityReadRequestBody, MlsRosterAuthorityReadResponseBody, MlsRosterRecord,
};
use arkret_models_crypto::KeyPackagesClaimResponseBody;
use arkret_wire::{EndpointId, EventKind, MlsCommitSubmission, ScopeRef};

use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::mls_lifecycle_live::{self as mls, Member};

pub(super) async fn start_group(
    alice: &Member,
    realm: &arkret_wire::RealmId,
) -> Result<(ArkretMlsGroup, arkret_wire::CommittedEventFullView)> {
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let genesis_binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut group = alice
        .mls_identity()?
        .create_group_with_governance_binding(&scope, &genesis_binding)?;
    group.install_local_creator_binding(
        alice.actor.clone(),
        Some(alice.authorize_event_id.clone()),
    )?;
    let leaves = group.verified_leaf_bindings()?;
    let [creator] = leaves.as_slice() else {
        anyhow::bail!("native Add founding leaf is not unique")
    };
    let creator_authority = MlsGenesisCreatorLeafAuthority {
        leaf_signature_key_base64url: creator.signature_key.clone(),
        endpoint: EndpointId::Device {
            device_id: alice.device.clone(),
        },
        authorization_event_ref: alice.authorize_event_id.clone(),
    };
    let (info, tree) = group.public_group_state_bytes()?;
    let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&info, &tree);
    let info_ref = arkret_wire::BlobRef::from_bytes(&info).to_string();
    let tree_ref = arkret_wire::BlobRef::from_bytes(&tree).to_string();
    let genesis = alice.client.author_event(realm.as_str(), EventKind::MlsGenesis.as_str(), mls::canonical(json!({
        "cipher_suite":mls::ACTIVE_SUITE,"group_info_ref":info_ref,"ratchet_tree_ref":tree_ref,
        "governance_binding":genesis_binding,"creator_leaf_authority":creator_authority,
        "created_at":arkret_canonical::format_timestamp_canonical(chrono::Utc::now())
    }))?).await?;
    crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
        &alice.client,
        &alice.account,
        alice.device.as_str(),
        &genesis,
        &genesis_public,
    )
    .await?;
    let accepted_genesis = mls::accepted_full_view(&alice.client, &genesis.event_id).await?;
    crate::scenarios::message_mls_cross_station_live::install_bindings(&mut group, &[alice])
        .await?;
    Ok((group, accepted_genesis))
}

pub(super) async fn exercise(
    governor: &ArkretServer,
    recipient_station: &ArkretServer,
    alice: &Member,
    bob: &Member,
    identity: ArkretMlsIdentity,
    roster: (ArkretMlsGroup, arkret_wire::CommittedEventFullView),
    claim: &KeyPackagesClaimResponseBody,
) -> Result<Value> {
    ensure!(
        governor.service_id() != recipient_station.service_id(),
        "Add attestation requires two actual authorities"
    );
    let (mut group, accepted_genesis) = roster;
    let genesis = &accepted_genesis.event;
    let realm = &genesis.require_realm_id().expect("Realm event");
    let scope = genesis.scope_ref.clone();
    let group_id = scope.canonical_mls_group_id()?;
    ensure!(
        claim.claims.len() == 1,
        "native Add requires the exact single actual claim"
    );
    let binding =
        MlsGovernanceBindingPayload::new(scope.clone(), Some(genesis.event_id.clone()), 0, 1, 0)?;
    let add = group.add_member_with_governance_binding(
        &mls::claimed_keypackage_record(&claim.claims[0], bob)?,
        &binding,
    )?;
    let (payload, material) = mls::commit_payload_with_public_material(
        &group,
        genesis.event_id.clone(),
        0,
        &add.commit,
        binding,
    )?;
    let event = alice
        .client
        .author_event(
            realm.as_str(),
            EventKind::MlsCommit.as_str(),
            mls::canonical(json!(payload))?,
        )
        .await?;
    let welcome = mls::signed_welcome(alice, &event, bob, &add.welcome)?;
    let submission = SelfAuthoritySubmitRequestBody::MlsCommit(MlsCommitSubmission {
        mls_group_state_material: Some(material.clone()),
        approval_signatures: None,

        recovery_source: None,

        commit_event: event.clone(),
        welcomes: vec![welcome.clone()],
        idempotency_key: arkret_wire::UuidV7::new(mls::fresh_uuid_v7().parse()?)?,
    });
    let accepted = crate::harness::expect_json(
        alice.client.post("/_arkret/self/events").json(&submission),
        reqwest::StatusCode::OK,
    )
    .await?;
    let committed = mls::accepted_full_view(&alice.client, &event.event_id).await?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(90);
    let (queued, acknowledgement_token) = loop {
        let page = mls::recipient_welcomes(&bob.client).await?;
        if !page.0.is_empty() {
            break page;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "the real recipient never received its accepted Add Welcome"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    ensure!(
        queued == vec![welcome.clone()] && !acknowledgement_token.is_empty(),
        "recipient substituted the actual admitted Welcome"
    );
    let mut joined =
        ArkretMlsGroup::join_from_verified_welcome_delivery(identity, &welcome, &committed)?;
    crate::scenarios::message_mls_cross_station_live::install_bindings(&mut joined, &[alice, bob])
        .await?;
    let state = joined.export_state_record()?;
    let bytes = serde_json::to_vec(&state)?;
    let mut saved = tempfile::NamedTempFile::new()?;
    use std::io::Write as _;
    saved.write_all(&bytes)?;
    saved.as_file().sync_all()?;
    let state = serde_json::from_slice(&std::fs::read(saved.path())?)?;
    let restored = ArkretMlsGroup::restore_from_state_record(&state)?;
    ensure!(
        restored.epoch() == 1,
        "recipient did not restore its actual durable Add state"
    );
    let request = MlsRosterAuthorityReadRequestBody {
        installation_nonce: None,
        full_manifest_digest: None,
        effective_scope: scope,
        mls_group_id: group_id,
        genesis_event_ref: genesis.event_id.clone(),
        target_commit_event_ref: event.event_id.clone(),
        target_epoch: 1,
        caller_actor_id: bob.actor.clone(),
        cursor: None,
    };
    let page = super::peer_keypackage_claims::peer(
        governor,
        recipient_station,
        arkret_wire::PATH_PEER_MLS_ROSTER_AUTHORITY,
        &request,
        None,
    )
    .await?;
    let db = governor
        .owned_database_url()
        .context("governance claim storage")?
        .to_owned();
    let claim_id = claim.claims[0].claim_id.clone();
    let event_id = event.event_id.to_string();
    let frozen=tokio::task::spawn_blocking(move || -> Result<Value>{
        let mut db=postgres::Client::connect(&db,postgres::NoTls)?;
        let rows=db.query("SELECT claim_attestation FROM mls_roster_add_claims WHERE claim_id=$1 AND commit_event_ref=$2", &[&claim_id, &event_id])?;
        ensure!(rows.len()==1,"one winning claim per exact accepted Add");
        Ok(rows[0].get(0))
    }).await??;
    ensure!(frozen == json!(claim.claims[0].claim_attestation));
    Ok(
        json!({"genesis":accepted_genesis,"submission":submission,"accepted":accepted,"committed":committed,
        "welcome":welcome,"recipient_welcome":queued,"durable_state_digest":arkret_canonical::sha256_digest(&bytes),"restored_epoch":restored.epoch(),
        "request":request,"page":page,"frozen_claim":frozen}),
    )
}

pub(super) const READ_OPERATION: &str = "ak.peer.mls.read.roster_authority.v1";

pub(super) fn verify(observations: &NativeOperationObservations, evidence: &Value) -> Result<()> {
    validate_registered_exchange_schemas(observations, &[READ_OPERATION])?;
    let request: MlsRosterAuthorityReadRequestBody =
        serde_json::from_value(evidence["request"].clone())?;
    let page: MlsRosterAuthorityReadResponseBody =
        serde_json::from_value(evidence["page"].clone())?;
    let exchange = original_exchange(observations, READ_OPERATION)?;
    verify_native_station_http_request(observations, exchange, &[])?;
    let governor =
        arkret_wire::DidCoreId::new(&exchange.explicit_request_headers["destination-service-id"])?;
    let history = native_station_resolution(observations, &governor, page.manifest.issued_at)?;
    arkret::verify_mls_roster_authority_pages(
        std::slice::from_ref(&page),
        &request,
        &governor,
        &request.target_commit_event_ref,
        &history,
    )?;
    let [
        MlsRosterRecord::Genesis { .. },
        MlsRosterRecord::Add {
            claim_attestation,
            commit_event_ref,
            ..
        },
    ] = page.records.as_slice()
    else {
        anyhow::bail!("expected Genesis and the actual accepted Add")
    };
    ensure!(
        *commit_event_ref == request.target_commit_event_ref
            && json!(claim_attestation) == evidence["frozen_claim"]
            && evidence["committed"]["event"]["event_id"] == json!(commit_event_ref)
            && evidence["welcome"]["keypackage_claim_ref"] == json!(claim_attestation.claim_id)
            && exchange.request_body == evidence["request"]
            && exchange.response_body == evidence["page"]
            && exchange.explicit_request_headers["source-service-id"]
                == claim_attestation.issuer_station_id.as_str()
    );
    verify_native_station_commits(
        observations,
        &[
            serde_json::from_value(evidence["genesis"].clone())?,
            serde_json::from_value(evidence["committed"].clone())?,
        ],
    )?;
    Ok(())
}

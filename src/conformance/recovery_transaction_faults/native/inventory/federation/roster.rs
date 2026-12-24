//! Recover one real Device leaf from a governance roster at its Account Station.
pub(super) mod pages;
use std::collections::BTreeMap;

use arkret::{
    ArkretMlsGroup, MlsMemberRosterAuthorityReadRequestBody, MlsRosterRecord,
    MlsSelfRosterAuthorityReadResponseBody,
};
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_kernel::content_history::ContentRecoverySource;
use arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialResponseBody;
use arkret_wire::EventId;

use super::*;
use crate::harness::{ArkretServer, CanonicalJsonBody as _};

pub(super) enum Check {
    Originals,
    Pages {
        members: Vec<Member>,
        size_limited: bool,
    },
}

struct Materials {
    genesis: MlsGroupStateMaterialResponseBody,
    recovery: BTreeMap<EventId, MlsGroupStateMaterialResponseBody>,
}

fn request(
    member: &Member,
    target: &CommittedEventFullView,
) -> Result<MlsMemberRosterAuthorityReadRequestBody> {
    Ok(MlsMemberRosterAuthorityReadRequestBody {
        effective_scope: target.event.scope_ref.clone(),
        target_commit_event_ref: target.event.event_id.clone(),
        target_epoch: target.event.as_mls_commit()?.next_epoch(),
        caller_actor_id: member.actor.clone(),
        cursor: None,
    })
}

async fn materials(
    member: &Member,
    request: &MlsMemberRosterAuthorityReadRequestBody,
    page: &MlsSelfRosterAuthorityReadResponseBody,
) -> Result<Materials> {
    let peer =
        arkret::verify_mls_member_roster_authority_pages(std::slice::from_ref(page), request)?;
    let sdk = member.client.sdk();
    let genesis = sdk
        .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
            &peer,
            &page.roster.manifest,
        ))
        .await?;
    let mut recovery = BTreeMap::new();
    for record in &page.roster.records {
        if let MlsRosterRecord::Recovery { commit_event, .. } = record {
            let selector = arkret::mls_roster_recovery_material_request(record, &peer)?;
            recovery.insert(
                commit_event.event_id.clone(),
                sdk.self_mls_group_state_material(&selector).await?,
            );
        }
    }
    ensure!(recovery.len() == 1);
    Ok(Materials { genesis, recovery })
}

fn install(
    group: &mut ArkretMlsGroup,
    page: &MlsSelfRosterAuthorityReadResponseBody,
    request: &MlsMemberRosterAuthorityReadRequestBody,
    material: &Materials,
) -> Result<()> {
    arkret::install_verified_mls_self_roster_bindings_with_recovery(
        group,
        std::slice::from_ref(page),
        request,
        &material.genesis,
        &material.recovery,
    )
    .map_err(anyhow::Error::msg)
}

async fn refused(member: &Member, request: &MlsMemberRosterAuthorityReadRequestBody) -> Result<()> {
    let reply = member
        .client
        .post(arkret_wire::PATH_SELF_MLS_ROSTER_AUTHORITY)
        .canonical_json(request)?
        .send()
        .await?;
    let status = reply.status();
    let body: Value = reply.json().await?;
    let problem: arkret_wire::Problem = serde_json::from_value(body.clone())?;
    ensure!(
        status.as_u16() == 503
            && problem.status == 503
            && problem.diagnostic_code() == "revision_unavailable"
            && body.get("roster").is_none()
            && body.get("recovery_signing_keys").is_none(),
        "{status} {body}"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    member: &Member,
    observer: &Member,
    home: &ArkretServer,
    governor: &ArkretServer,
    home_db: &str,
    governor_db: &str,
    replacement_group: &mut ArkretMlsGroup,
    observer_group: &mut ArkretMlsGroup,
    inventory: &ContentRecoveryInventory,
    genesis: &CommittedEventFullView,
    add: &CommittedEventFullView,
    external: &CommittedEventFullView,
    remove: &CommittedEventFullView,
) -> Result<()> {
    let h = request(member, remove)?;
    let g = request(observer, remove)?;
    let page = member
        .client
        .sdk()
        .self_mls_roster_authority(&h)
        .await
        .context("H projects G's recovery evidence")?;
    let [
        MlsRosterRecord::Genesis {
            genesis_event_ref,
            leaf_signature_key_base64url: founding_key,
            ..
        },
        MlsRosterRecord::Add {
            commit_event_ref, ..
        },
        record @ MlsRosterRecord::Recovery {
            commit_event,
            covering_commit,
            producer_signer_fact,
            recovery_source,
            base_group_info_ref,
            base_ratchet_tree_ref,
        },
    ] = page.roster.records.as_slice()
    else {
        anyhow::bail!(
            "expected Genesis, Add and one External in the H roster; received {} records",
            page.roster.records.len()
        );
    };
    ensure!(
        genesis_event_ref == &genesis.event.event_id
            && commit_event_ref == &add.event.event_id
            && commit_event == &external.event
            && covering_commit == &external.commit
            && page.roster.next_cursor.is_none()
            && page.roster.manifest.target_commit_event_ref == remove.event.event_id
            && page.roster.manifest.governance_station_id == *governor.service_id()
    );
    let prior = add.event.as_mls_commit()?;
    ensure!(
        base_group_info_ref == prior.group_info_ref()
            && base_ratchet_tree_ref == prior.ratchet_tree_ref()
    );
    human::ensure_commit_signed_by(covering_commit, governor)?;
    let fact = producer_signer_fact
        .as_account_device()
        .context("expected the historical Human Device")?;
    ensure!(
        fact.key.authorization_ref == inventory.pcr_cut
            && fact.device_id == member.device
            && commit_event
                .actual_signer()
                .as_account_id()
                .context("expected account")?
                .station_id
                == *home.service_id()
            && recovery_source.attestation.replacement == inventory.replacement
    );
    let keys = page
        .recovery_signing_keys
        .as_deref()
        .context("missing H key projection")?;
    ensure!(
        keys.len() == 1
            && keys[0].record_digest.as_str() == arkret_canonical::canonical_sha256(record)?
            && keys[0].public_key_base64url == fact.key.public_key_base64url
            && keys[0].public_key_base64url.as_str()
                == inventory.replacement.signature_key_base64url
    );
    arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
        commit_event,
        producer_signer_fact,
        commit_event.event_id.digest_suite_code().digest_suite(),
    )?;
    let home_material = materials(member, &h, &page).await?;
    arkret::verify_mls_recovery_roster_path(
        record,
        &home_material.recovery[&commit_event.event_id],
    )?;
    let peer = h.with_accepted_genesis(genesis.event.event_id.clone());
    let peer_wire = arkret_canonical::canonical_json_bytes(&peer)?;
    let records_wire = arkret_canonical::canonical_json_bytes(&page.roster.records)?;

    // Withhold H's base original while the real G continues to serve exactly the same records.
    let base_id = add.commit.commit_id.to_string();
    let base_event = add.event.event_id.to_string();
    let pk: i64 = query(home_db, move |db| {
        let row = db.query_one(
            "SELECT c.event_pk FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
            WHERE c.commit_id=$1 AND e.envelope->>'event_id'=$2",
            &[&base_id, &base_event],
        )?;
        let pk: i64 = row.try_get(0)?;
        ensure!(
            db.execute(
                "UPDATE stream_commits SET event_pk=NULL WHERE commit_id=$1 AND event_pk=$2",
                &[&base_id, &pk]
            )? == 1
        );
        Ok(pk)
    })
    .await?;
    let missing = async {
        let (status, bytes) = governor
            .signed_peer_post(
                home,
                arkret_wire::PATH_PEER_MLS_ROSTER_AUTHORITY,
                &peer_wire,
                governor.service_id(),
            )
            .await?;
        ensure!(
            status.is_success(),
            "G stopped serving during the H-only fault: {status}"
        );
        let original: arkret::MlsRosterAuthorityReadResponseBody = serde_json::from_slice(&bytes)?;
        ensure!(arkret_canonical::canonical_json_bytes(&original.records)? == records_wire);
        ensure!(
            original.resolution_index()?[recovery_source.origin_resolution_digest.as_str()]
                .service_id
                == *home.service_id()
        );
        refused(member, &h).await
    }
    .await;
    let id = add.commit.commit_id.to_string();
    query(home_db, move |db| {
        ensure!(
            db.execute(
                "UPDATE stream_commits SET event_pk=$2 WHERE commit_id=$1 AND event_pk IS NULL",
                &[&id, &pk]
            )? == 1
        );
        Ok(())
    })
    .await?;
    missing.context("H without the accepted base original")?;
    eprintln!(
        "missing H base original: G 200 original records, H 503 revision_unavailable, zero projected keys"
    );

    // Both sources in this fixture were genuinely issued by H, for different winning Events.
    let a = external.commit.commit_id.to_string();
    let b = remove.commit.commit_id.to_string();
    let (saved, remove_source) = query(governor_db, move |db| {
        let row = db.query_one(
            "SELECT a.recovery_source,b.recovery_source FROM content_recovery_group_commits a,
             content_recovery_group_commits b WHERE a.commit_id=$1 AND a.step='external'
             AND b.commit_id=$2 AND b.step='remove'",
            &[&a, &b],
        )?;
        let original: Vec<u8> = row.try_get(0)?;
        let other: Vec<u8> = row.try_get(1)?;
        let source: ContentRecoverySource = serde_json::from_slice(&other)?;
        ensure!(
            original != other
                && db.execute(
                    "UPDATE content_recovery_group_commits SET recovery_source=$2
             WHERE commit_id=$1 AND recovery_source=$3",
                    &[&a, &other, &original],
                )? == 1
        );
        Ok((original, source))
    })
    .await?;
    let wrong = refused(member, &h).await;
    let id = external.commit.commit_id.to_string();
    query(governor_db, move |db| {
        ensure!(
            db.execute(
                "UPDATE content_recovery_group_commits SET recovery_source=$2 WHERE commit_id=$1",
                &[&id, &saved]
            )? == 1
        );
        Ok(())
    })
    .await?;
    wrong.context("a Remove cannot supply the External's source")?;
    eprintln!("wrong original recovery source: H 503 revision_unavailable, zero projected keys");

    let fresh = member.client.sdk().self_mls_roster_authority(&h).await?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&fresh.roster.records)? == records_wire
            && fresh.recovery_signing_keys == page.recovery_signing_keys
    );
    install(replacement_group, &fresh, &h, &home_material)?;
    let observer_page = observer.client.sdk().self_mls_roster_authority(&g).await?;
    ensure!(arkret_canonical::canonical_json_bytes(&observer_page.roster.records)? == records_wire);
    let mut client_material = materials(observer, &g, &observer_page).await?;
    let before = observer_group.retained_verified_leaf_bindings()?;
    ensure!(
        founding_key.as_str()
            == arkret_canonical::base64url_encode(observer.key.verifying_key().as_bytes())
            && founding_key != &keys[0].public_key_base64url
            && before
                .iter()
                .all(|leaf| leaf.actor_id == observer.actor && &leaf.signature_key == founding_key)
            && observer_group.verified_leaf_bindings().is_err(),
        "unexpected verified leaf before installing the recovery record"
    );
    let base = client_material
        .recovery
        .remove(&external.event.event_id)
        .context("External base material absent")?;
    let missing = install(observer_group, &observer_page, &g, &client_material)
        .expect_err("missing RFC base");
    ensure!(
        missing.to_string().contains("base material is missing")
            && observer_group.retained_verified_leaf_bindings()? == before
    );
    client_material.recovery.insert(
        external.event.event_id.clone(),
        client_material.genesis.clone(),
    );
    let wrong_path =
        install(observer_group, &observer_page, &g, &client_material).expect_err("wrong RFC base");
    ensure!(
        wrong_path.to_string().contains("recovery RFC path")
            && observer_group.retained_verified_leaf_bindings()? == before
    );
    client_material
        .recovery
        .insert(external.event.event_id.clone(), base);
    let mut wrong_source = observer_page.clone();
    let Some(MlsRosterRecord::Recovery {
        recovery_source, ..
    }) = wrong_source.roster.records.last_mut()
    else {
        anyhow::bail!("missing original recovery record");
    };
    recovery_source.origin_resolution_digest =
        arkret::resolution_digest(&remove_source.origin_resolution)?;
    recovery_source.attestation = remove_source.attestation;
    ensure!(
        install(observer_group, &wrong_source, &g, &client_material).is_err()
            && observer_group.retained_verified_leaf_bindings()? == before
    );
    let mut other_producer = record.clone();
    let MlsRosterRecord::Recovery {
        producer_signer_fact,
        ..
    } = &mut other_producer
    else {
        anyhow::bail!("missing original recovery record");
    };
    producer_signer_fact
        .as_account_device_mut()
        .context("missing native Device fact")?
        .key
        .public_key_base64url = founding_key.clone();
    ensure!(other_producer.recovery_producer_key().is_err());
    let mut wrong_key = observer_page.clone();
    wrong_key
        .recovery_signing_keys
        .as_mut()
        .context("missing projected key")?[0]
        .public_key_base64url = founding_key.clone();
    let mismatch =
        install(observer_group, &wrong_key, &g, &client_material).expect_err("foreign leaf key");
    ensure!(
        mismatch
            .to_string()
            .contains("another original record or replacement")
            && observer_group.retained_verified_leaf_bindings()? == before
            && observer_group.verified_leaf_bindings().is_err()
    );
    eprintln!(
        "client refused missing base, different RFC base, wrong original source and mismatched public key; replacement absent after each refusal"
    );
    install(observer_group, &observer_page, &g, &client_material)?;
    let leaves = observer_group.verified_leaf_bindings()?;
    ensure!(
        leaves == replacement_group.verified_leaf_bindings()?
            && leaves.len() == 2
            && leaves.iter().any(|leaf| leaf.actor_id == member.actor
                && leaf.signature_key == keys[0].public_key_base64url
                && leaf.device_authorize_event_id.as_ref() == Some(&member.authorize_event_id)
                && leaf.endpoint
                    == arkret::MlsEndpointIdentity::human_device(
                        member.account.principal_id.clone(),
                        member.device.clone()
                    ))
    );
    eprintln!(
        "verified recovery roster: External={} Remove={} epoch={} record_digest={} device_key={} leaves={}",
        external.commit.commit_id,
        remove.commit.commit_id,
        h.target_epoch,
        keys[0].record_digest,
        keys[0].public_key_base64url,
        leaves.len()
    );
    Ok(())
}

//! A signed Add is prepared from the successful self claim, then held locally
//! while the server commits a new permission or device generation.
use arkret_models_crypto::KeyPackagesClaimRequestBody;
use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_wire::{AccountId, Event, MlsCommitSubmission, UuidV7};

use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::agent_runtime_live::{AgentRuntimeSession, join_controller_agent};
use crate::scenarios::mls_lifecycle_live::{
    claimed_keypackage_record, commit_payload_with_public_material, fresh_uuid_v7, signed_welcome,
};

pub(super) async fn join_reader(
    station: &ArkretServer,
    coauth: &MockCoauthIntrospectionServer,
    controller: &Member,
    realm: &RealmId,
    sidecar: &RealmId,
    join: &Value,
) -> Result<AccountId> {
    let client = &controller.client;
    let agent = AgentRuntimeSession::establish(
        station,
        coauth,
        client,
        &controller.account,
        "sidecar-claims-reader",
    )
    .await?;
    let joined = join_controller_agent(
        client,
        &controller.account,
        realm,
        serde_json::from_value(join["event_id"].clone())?,
        &agent.agent_account,
    )
    .await?;
    let view = client.sdk().sidecar_get(sidecar).await?;
    let [reader] = view
        .current_permissions
        .as_deref()
        .context("missing reader")?
    else {
        bail!("expected one project Agent before the owner claim")
    };
    ensure!(
        reader.agent_account_id == agent.agent_account
            && reader.agent_join_event_id == joined.event_ref
            && reader.permission_commit_id.is_none()
            && view.mls_context.current_controller_device_ready
            && view.mls_context.epoch == 0
            && view.effective_endpoints.is_empty(),
        "reader must be admitted without an active leaf or permission commit"
    );
    Ok(agent.agent_account)
}

pub(super) async fn change_reader(
    controller: &Member,
    agent: &AccountId,
    sidecar: &RealmId,
    genesis: &Event,
) -> Result<()> {
    super::super::private_reply::set_private_permission(controller, sidecar, agent).await?;
    let view = controller.client.sdk().sidecar_get(sidecar).await?;
    let [reader] = view
        .current_permissions
        .as_deref()
        .context("missing changed reader")?
    else {
        bail!("reader set changed unexpectedly")
    };
    ensure!(
        &reader.agent_account_id == agent
            && reader.reply_allowed
            && reader.permission_commit_id.is_some()
            && view.mls_context.current_controller_device_ready
            && view.mls_context.epoch == 0
            && view.mls_context.genesis_event_ref == genesis.event_id
            && view.effective_endpoints.is_empty(),
        "permission.set did not advance the reader cut independently of the MLS group"
    );
    Ok(())
}

pub(super) async fn signed(
    controller: &Member,
    target: &Member,
    realm: &RealmId,
    genesis: &Event,
    group: &mut arkret::ArkretMlsGroup,
    accepted: &KeyPackagesClaimResponseBody,
) -> Result<SelfAuthoritySubmitRequestBody> {
    let resolution = controller
        .client
        .sdk()
        .open_service_resolution(&controller.account.station_id)
        .await?;
    arkret::verify_keypackage_claim_outcome(accepted, &resolution)?;
    let claim = &accepted.claims[0];
    ensure!(claim.authorization_event_id == target.authorize_event_id);
    let claimed = claimed_keypackage_record(claim, target)?;
    let founding: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
        serde_json::from_value(json!(genesis.payload))?;
    founding.validate()?;
    ensure!(
        founding.governance_binding.effective_scope() == &genesis.scope_ref && group.epoch() == 0
    );
    let revision = founding.governance_binding.key_access_revision();
    let binding = arkret::MlsGovernanceBindingPayload::new(
        genesis.scope_ref.clone(),
        Some(genesis.event_id.clone()),
        0,
        1,
        revision,
    )?;
    let add = group.add_member_with_governance_binding(&claimed, &binding)?;
    let (payload, material) = commit_payload_with_public_material(
        group,
        genesis.event_id.clone(),
        revision,
        &add.commit,
        binding,
    )?;
    let mut event = controller
        .client
        .author_event(
            realm.as_str(),
            EventKind::MlsCommit.as_str(),
            canonical(json!(payload))?,
        )
        .await?;
    event.scope_ref = genesis.scope_ref.clone();
    crate::harness::refresh_typed_event_proof_with_signing_seed(
        &mut event,
        controller.key.to_bytes(),
    )?;
    let welcome = signed_welcome(controller, &event, target, &add.welcome)?;
    ensure!(welcome.keypackage_claim_ref.as_str() == claim.claim_id);
    let submission = SelfAuthoritySubmitRequestBody::MlsCommit(MlsCommitSubmission {
        mls_group_state_material: Some(material),
        approval_signatures: None,
        recovery_source: None,
        commit_event: event,
        welcomes: vec![welcome],
        idempotency_key: UuidV7::new(fresh_uuid_v7().parse()?)?,
    });
    submission.validate()?;
    Ok(submission)
}

pub(super) fn assert_unspent(
    before: &Value,
    request: &KeyPackagesClaimRequestBody,
    accepted: &KeyPackagesClaimResponseBody,
) -> Result<()> {
    let receipt = &accepted.claim_receipt;
    for (table, field, original) in [
        ("keypackage_claim_sources", "request_body", json!(request)),
        ("peer_keypackage_claims", "outcome", json!(accepted)),
    ] {
        let mut rows = before[table]
            .as_array()
            .context("claim ledger")?
            .iter()
            .filter(|row| {
                row["source_id"] == receipt.source_id.as_str()
                    && row["claim_request_token"] == request.claim_request_token.as_str()
            });
        let row = rows.next().context("accepted claim absent")?;
        ensure!(
            rows.next().is_none()
                && row[field] == original
                && row["request_digest"] == receipt.request_digest.as_str()
                && (table != "peer_keypackage_claims" || row["state"] == "claimed"),
            "accepted claim or original changed before submission in {table}"
        );
    }
    Ok(())
}

pub(super) async fn assert_no_retry_record(url: &str, key: String) -> Result<()> {
    let url = url.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let row = db.query_one(
            "SELECT count(*) FROM idempotency_keys WHERE idempotency_key=$1",
            &[&key],
        )?;
        ensure!(
            row.get::<_, i64>(0) == 0,
            "refused Add reserved its retry key"
        );
        Ok(())
    })
    .await?
}

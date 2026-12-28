//! Fence both devices after a claim by accepting a new generation through the PCR.
use anyhow::{Context, Result, ensure};
use arkret_models_crypto::{RecoveryCreateResponseBody, SecurityTransactionCreateRequestBody};
use arkret_wire::{Base64UrlString, DeviceId, DidUrl, RecoveryMethod, StreamCommit};
use cotest_test_support::provisioning::FoundingDeviceKey;

use super::{Member, MockCoauthIntrospectionServer};
use crate::harness::{
    ArkretServer, CanonicalJsonBody as _, ClientSession, expect_json,
    register_additional_event_signing_identity,
};
use crate::scenarios::bridge_contracts::session_grant::{
    mock_recovery_session_grant, mock_session_grant_coordinates,
};
use crate::scenarios::device_revoke_live::{
    DeviceAuthor, create_verified_recovery_unlock_session_bound,
};
use crate::scenarios::human_pcr_station_binding::recovery;

pub(super) async fn advance(
    station: &ArkretServer,
    coauth: &MockCoauthIntrospectionServer,
    controller: &Member,
    target: &Member,
    url: &str,
) -> Result<()> {
    let original = controller
        .client
        .principal
        .as_ref()
        .context("controller custody")?;
    let sibling = target.client.principal.as_ref().context("target custody")?;
    let policy = original
        .founding_policy
        .as_ref()
        .context("genesis recovery policy")?;
    ensure!(
        controller.account == target.account
            && controller.device != target.device
            && original.pcr_realm_id == sibling.pcr_realm_id
            && controller.account == policy.account_id
            && &policy.trust_domain == station.trust_domain(),
        "expected two devices under the same PCR and founding policy"
    );

    // identity_test_support commits this exact recovery method at PCR genesis.
    let backup = arkret_crypto::identity_root::derive_identity_recovery_key_material(
        &controller.key.to_bytes(),
        0,
    )?;
    let method = policy
        .methods
        .iter()
        .find_map(|entry| match entry {
            RecoveryMethod::RecoveryUnlock { keys } => keys
                .iter()
                .find(|key| {
                    key.public_key_multibase == backup.recovery_proof_public_key_multikey
                        && key.backup_hpke.public_key_multibase
                            == backup.backup_hpke_public_key_multikey
                })
                .map(|key| &key.verification_method),
            _ => None,
        })
        .context("recovery material differs from the signed founding policy")?;

    // Keep both existing clients unchanged. Only a recovery-scoped credential
    // is issued to the new key, without pre-authorizing it in the PCR.
    let mut candidate = original.clone();
    candidate.device_id = DeviceId::new(arkret_identifiers::new_prefixed_uuid7("ak:device:"))?;
    candidate.device_signing_key =
        FoundingDeviceKey::generate(candidate.device_id.as_str())?.signing_key();
    let seed = candidate.device_signing_key.to_bytes();
    candidate.device_hpke_private_key = None;
    register_additional_event_signing_identity(
        candidate.did.as_str(),
        seed,
        DidUrl::new(format!("{}#{}", candidate.did, candidate.device_id))
            .map_err(anyhow::Error::msg)?,
        station.service_id().clone(),
    );
    let grant = mock_recovery_session_grant(
        candidate.core_id.as_str(),
        candidate.device_id.as_str(),
        station.service_id().as_str(),
    );
    let coordinates = mock_session_grant_coordinates(&grant)?;
    ensure!(
        coordinates.account_id == controller.account
            && coordinates.device_id.as_ref() == Some(&candidate.device_id)
    );
    // The candidate proves device possession separately from DPoP on the recovery grant.
    let holder_key =
        FoundingDeviceKey::generate(&format!("{}-holder", candidate.device_id))?.signing_key();
    let holder = holder_key.verifying_key();
    ensure!(
        holder != candidate.device_signing_key.verifying_key(),
        "recovery DPoP must use an independent key"
    );
    coauth.bind_recovery_session_grant(
        &grant,
        candidate.core_id.as_str(),
        candidate.device_id.as_str(),
        &candidate.pcr_realm_id,
        &holder,
    )?;
    let client = station.actor_client(
        candidate.did.as_str(),
        candidate.device_id.as_str(),
        ClientSession::Canonical {
            grant,
            signing_key: std::sync::Arc::new(holder_key),
        },
        Some(candidate.clone()),
    )?;
    let jwk = arkret_signatures::JsonWebKey::from_ed25519_verifying_key(&holder);
    let jkt = Base64UrlString::new(arkret_signatures::dpop::dpop_jwk_thumbprint(&jwk)?)
        .map_err(anyhow::Error::msg)?;
    let session = create_verified_recovery_unlock_session_bound(
        &client,
        &DeviceAuthor::from_client(&client)?,
        method,
        backup.recovery_proof_seed,
        seed,
        (coordinates.grant_ref.clone(), jkt.clone()),
        station.trust_domain().clone(),
    )
    .await?;
    ensure!(
        session.current_device_generation == 1
            && session.account_id == controller.account
            && session.session_grant_ref == coordinates.grant_ref
            && session.session_grant_cnf_jkt == jkt
            && session.requesting_device_id == candidate.device_id
            && session.policy_id == policy.policy_id
            && session.policy_revision == policy.policy_revision,
        "verified session did not bind the recovery grant, holder, generation and policy"
    );
    let create = recovery::signed_recovery_request(
        &candidate,
        &session,
        method,
        backup.recovery_proof_seed,
    )?;
    let body = SecurityTransactionCreateRequestBody::Recovery(create.clone());
    let projected: RecoveryCreateResponseBody = serde_json::from_value(
        expect_json(
            client
                .post("/_arkret/self/security-transactions")
                .canonical_json(&body)?,
            reqwest::StatusCode::OK,
        )
        .await?,
    )?;
    let completion = recovery::completion_from_create_response(projected, &create)?;
    let accepted = &completion.completion_attestation;
    ensure!(
        accepted.new_device_generation == 2
            && accepted.replacement_device_id == candidate.device_id
    );

    // Observe the committed cut before retrying the already prepared old Add.
    let database = url.to_owned();
    let realm = candidate.pcr_realm_id.to_string();
    let commits = tokio::task::spawn_blocking(move || -> Result<Vec<StreamCommit>> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let rows = db.query(
            "SELECT c.commit_json, (g.value->>'current_device_generation')::bigint
             FROM stream_commits c
             JOIN pcr_device_generation_current_states g USING (realm_id)
             WHERE c.realm_id=$1 AND c.stream_ref->>'kind'='realm'
             ORDER BY c.stream_position DESC LIMIT 2",
            &[&realm],
        )?;
        ensure!(rows.len() == 2, "missing PCR generation change commits");
        rows.iter()
            .rev()
            .map(|row| {
                ensure!(
                    row.try_get::<_, i64>(1)? == 2,
                    "PCR generation was not advanced"
                );
                let commit: StreamCommit =
                    serde_json::from_value(row.try_get::<_, serde_json::Value>(0)?)?;
                commit.validate_shape()?;
                commit.validate_content_address()?;
                Ok(commit)
            })
            .collect()
    })
    .await??;
    let head = &session.realm_stream_head;
    let mut predecessor = &head.commit_id;
    let mut position = head.stream_position;
    for (commit, reference) in commits.iter().zip([
        &accepted.reanchor_event_ref,
        &accepted.device_authorization_event_ref,
    ]) {
        position = position.checked_add(1).context("PCR position overflow")?;
        ensure!(
            commit.previous_commit_ref.as_ref() == Some(predecessor)
                && commit.stream_ref == head.stream_ref
                && commit.stream_position == position
                && commit.commit_id == reference.commit_id
                && commit.event_ref == reference.event_id
                && commit.stream_ref == reference.stream_ref
                && commit.stream_position == reference.stream_position,
            "PCR does not contain the consecutive accepted recovery unit"
        );
        predecessor = &commit.commit_id;
    }
    Ok(())
}

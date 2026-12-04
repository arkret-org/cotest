//! Publish an independent Organization and select its operational control key.
use anyhow::{Context as _, Result, ensure};
use arkret_models_identity::DidOperationSubmitResponseBody;
use arkret_signatures::webvh::{OrganizationInceptionInput, PreparedPrincipalInception};
use arkret_wire::{Did, DidUrl};
use ed25519_dalek::SigningKey;

use crate::harness::expect_json;
use crate::scenarios::agent_runtime_live::coauth_session_evidence::ActualAgentDeployment;

pub(crate) struct PublishedOrganization {
    pub inception: PreparedPrincipalInception,
    pub publication: DidOperationSubmitResponseBody,
    pub did: Did,
    pub control_key: SigningKey,
    pub control_method: DidUrl,
}

pub(crate) fn entropy() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).context("native Org key/nonce entropy")?;
    Ok(bytes)
}

pub(crate) async fn publish(
    hosting: &ActualAgentDeployment,
    prefix: &str,
) -> Result<PublishedOrganization> {
    let root = entropy()?;
    let next = entropy()?;
    let control = entropy()?;
    let control_key = SigningKey::from_bytes(&control);
    let next_public = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        SigningKey::from_bytes(&next).verifying_key().as_bytes(),
    );
    let local_id = format!("{prefix}-{}", uuid::Uuid::now_v7());
    let inception =
        arkret_signatures::webvh::prepare_organization_inception(&OrganizationInceptionInput {
            provider_endpoint: &hosting.station.base_url(),
            local_id: &local_id,
            version_created_at: chrono::Utc::now(),
            root_seed: &root,
            next_root_public_key_multibase: &next_public,
            control_public_key: &control_key.verifying_key().to_bytes(),
        })?;
    let publication: DidOperationSubmitResponseBody = serde_json::from_value(
        expect_json(
            hosting
                .station
                .http()
                .post(
                    hosting
                        .station
                        .url("/_arkret/root/identity/submit-did-operation"),
                )
                .bearer_auth(&hosting.webvh_registration_bearer)
                .json(&inception.submit_body),
            reqwest::StatusCode::OK,
        )
        .await?,
    )?;
    publication.validate_accepted_for_request(&inception.submit_body)?;
    let did = Did::new(&inception.did)?;
    let document: arkret_identity::DidDocument =
        serde_json::from_value(inception.log_entry["state"].clone())?;
    ensure!(
        document.id == did,
        "published native Org document names another DID"
    );
    let normalized = arkret_models_identity::normalized_did_document(&document)?;
    let control_method = document
        .verification_methods
        .keys()
        .filter_map(|id| DidUrl::new(id).ok())
        .find(|method| {
            normalized["capability_invocations"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|row| row["verification_method"].as_str() == Some(method.as_str()))
                && normalized["verification_methods"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|row| {
                        row["verification_method"].as_str() == Some(method.as_str())
                            && row["controller_did"].as_str() == Some(did.as_str())
                    })
                && arkret_identity::public_key_material_from_document(&document, method)
                    .ok()
                    .and_then(|key| key.ed25519_bytes().ok())
                    == Some(control_key.verifying_key().to_bytes())
        })
        .context("published native Org control method absent")?;
    Ok(PublishedOrganization {
        inception,
        publication,
        did,
        control_key,
        control_method,
    })
}

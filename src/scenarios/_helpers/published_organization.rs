//! Publish an independent Organization and select its operational control key.
use anyhow::{Context as _, Result, ensure};
use arkret_signatures::webvh::{OrganizationInceptionInput, PreparedPrincipalInception};
use arkret_wire::{Did, DidUrl};
use ed25519_dalek::SigningKey;

use super::self_hosted_webvh::MethodHost;
use crate::harness::deployment::ActualAgentDeployment;

pub(crate) struct PublishedOrganization {
    pub inception: PreparedPrincipalInception,
    pub publication: Vec<serde_json::Value>,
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
    let host = MethodHost::start(&hosting.station).await?;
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
            principal_endpoint: &host.base,
            local_id: &local_id,
            version_created_at: arkret_canonical::Timestamp::now(),
            root_seed: &root,
            next_root_public_key_multibase: &next_public,
            control_public_key: &control_key.verifying_key().to_bytes(),
        })?;
    let did = Did::new(&inception.did)?;
    host.publish(std::slice::from_ref(&inception.log_entry))?;
    let publication = host.read(&hosting.station, &did).await?;
    ensure!(
        publication == [inception.log_entry.clone()],
        "host changed organization history"
    );
    hosting
        .method_hosts
        .lock()
        .expect("method hosts")
        .push(host);
    let document: arkret_identity::W3cDidDocument =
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

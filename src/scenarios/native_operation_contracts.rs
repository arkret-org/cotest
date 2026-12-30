//! Operation-level native contracts. Observations and declarations are not coverage.
use anyhow::{Context as _, Result, ensure};
use cotest_test_support::operation_observation::{NativeOperationObservations, observe};
use serde_json::{Value, json};

mod agent_action_requests;
pub async fn agent_action_requests() -> Result<()> {
    crate::harness::heap_future(agent_action_requests::run).await
}

mod call_invitation;
pub(crate) use call_invitation::mls_pair;
mod peer_consent;

pub async fn peer_consent() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(peer_consent::run).await
}

pub async fn call_invitation() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(call_invitation::run).await
}

mod account_erasure_status;
mod account_logout;
pub use account_erasure_status::{
    departed_peer_status, inflight_peer_status, mixed_peer_status, retained_peer_status,
};

pub async fn account_erasure_status() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(account_erasure_status::run).await
}
mod actor_private;
mod media_token;
pub(super) mod mimi_message;
mod mimi_notify;
mod peer_contacts;
mod peer_events;
mod peer_invite;
mod peer_keypackage_claims;
pub(crate) use peer_keypackage_claims::await_source_claim;
mod peer_watch;
pub(crate) mod realm_invite_links;
mod watch_current;

pub async fn realm_invite_links() -> Result<()> {
    crate::harness::heap_future(realm_invite_links::run).await
}

pub async fn peer_contacts() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(peer_contacts::run).await
}

pub async fn peer_keypackage_claims() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(peer_keypackage_claims::run).await
}

mod blob_presign;
mod capture_blob;
pub async fn capture_blob() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(capture_blob::run).await
}
mod consent;
mod device_pairing;
mod identity_reservations;
mod mimi_claim;
mod mimi_control;
mod mls_interop;
mod mls_roster_claim;

pub async fn blob_presign() -> Result<()> {
    validate_registered_schema_bindings()?;
    blob_presign::run().await
}

mod applet_installations;
mod applet_managed_configuration;
mod peer_membership_reads;
mod peer_signal;
mod policy_recovery;

pub async fn recovery_policy_successor_republication() -> Result<()> {
    crate::harness::heap_future(policy_recovery::successor_republication).await
}

mod device_revoke;
mod private_storage;

pub async fn applet_managed_configuration() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(applet_managed_configuration::run).await
}

pub async fn applet_managed_signed_previews() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(applet_managed_configuration::signed_previews).await
}

pub async fn applet_installations() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(applet_installations::run).await
}

pub async fn identity_reservations() -> Result<()> {
    validate_registered_schema_bindings()?;
    identity_reservations::run().await
}

pub async fn account_consent() -> Result<()> {
    validate_registered_schema_bindings()?;
    consent::run().await
}

pub async fn mls_interop() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(mls_interop::run).await
}

pub async fn account_private_storage() -> Result<()> {
    validate_registered_schema_bindings()?;
    private_storage::run().await
}
mod session_grants;

pub async fn account_policy_recovery() -> Result<()> {
    validate_registered_schema_bindings()?;
    policy_recovery::run().await
}

pub async fn account_device_revoke() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(device_revoke::run).await
}

pub async fn account_device_pairing() -> Result<()> {
    validate_registered_schema_bindings()?;
    device_pairing::run().await
}

pub async fn account_device_sessions() -> Result<()> {
    validate_registered_schema_bindings()?;
    session_grants::run().await
}

const OBLIGATIONS: &str = include_str!("../../tests/fixtures/native-operation-contracts.json");

fn retain_attempt(name: &str, observations: &NativeOperationObservations) -> Result<()> {
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        let name = format!(
            "attempt-{name}-{}.json",
            arkret_canonical::Timestamp::now().as_millisecond()
        );
        std::fs::write(
            std::path::PathBuf::from(directory).join(name),
            serde_json::to_vec_pretty(
                &json!({"status":"observed_not_verified","observations":observations}),
            )?,
        )?;
    }
    Ok(())
}
fn retain_diagnostic(name: &str, diagnostic: &Value) -> Result<()> {
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join(format!(
                "diagnostic-{name}-{}.json",
                arkret_canonical::Timestamp::now().as_millisecond()
            )),
            serde_json::to_vec_pretty(diagnostic)?,
        )?;
    }
    Ok(())
}
const ACCOUNT_CREATION: [&str; 3] = [
    "ak.gate.account.authentication_handoff.exchange.create.v1",
    "ak.gate.account.command.register.v1",
    "ak.gate.account.read.onboarding.v1",
];

fn operation_schema_document(
    artifacts: &std::path::Path,
    reference: &str,
) -> Result<(String, Value)> {
    let (file, fragment) = reference.split_once('#').unwrap_or((reference, ""));
    ensure!(
        file.starts_with("schemas/") && !file.split('/').any(|part| part == ".."),
        "operation schema escapes the normative schema directory"
    );
    let document: Value = serde_json::from_slice(&std::fs::read(artifacts.join(file))?)?;
    let identifier = document["$id"]
        .as_str()
        .context("normative schema document has no $id")?;
    let identifier = if fragment.is_empty() {
        identifier.to_owned()
    } else {
        format!("{identifier}#{fragment}")
    };
    Ok((identifier, document))
}

/// Check a typed result against its exact registered response fragment.
/// This is a schema assertion, independent of native execution evidence.
pub fn validate_operation_response(
    operation: arkret_wire::ServiceOperationId,
    response: &impl serde::Serialize,
) -> Result<()> {
    let reference = operation
        .descriptor()
        .response_schema_ref
        .context("operation has no response schema")?;
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir()
        .context("operation schema artifacts are unavailable")?;
    let (identifier, document) = operation_schema_document(&artifacts, reference)?;
    let mut registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()?
        .context("schema registry absent")?;
    let document_id = document["$id"]
        .as_str()
        .context("schema document id absent")?
        .to_owned();
    registry.register(document_id, document);
    registry
        .validate_value(&identifier, &serde_json::to_value(response)?)
        .with_context(|| format!("invalid response for {operation}"))?;
    Ok(())
}

pub fn validate_registered_schema_bindings() -> Result<()> {
    let obligations: Value = serde_json::from_str(OBLIGATIONS)?;
    let mut registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()?
        .context("schema registry absent")?;
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir()
        .context("schema artifacts absent")?;
    let mut documents = std::collections::BTreeSet::new();
    for operation in obligations["operations"]
        .as_array()
        .context("native operations absent")?
    {
        let operation_id = arkret_wire::ServiceOperationId::from_wire(
            operation["operation_id"]
                .as_str()
                .context("native operation id absent")?,
        )
        .context("native operation is not registered")?;
        let descriptor = operation_id.descriptor();
        for reference in [
            descriptor.request_schema_ref,
            descriptor.response_schema_ref,
        ]
        .into_iter()
        .flatten()
        {
            let (identifier, document) = operation_schema_document(&artifacts, reference)?;
            let document_id = document["$id"]
                .as_str()
                .context("schema document id absent")?
                .to_owned();
            if documents.insert(document_id.clone()) {
                registry.register(document_id, document);
            }
            ensure!(
                registry.schema(&identifier).is_some(),
                "native operation schema reference did not resolve exactly once: {} {reference}",
                operation_id.as_str()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use arkret_wire::ServiceOperationId;

    use super::*;

    #[test]
    fn account_agent_and_mls_operations_require_structured_bodies() -> Result<()> {
        let artifacts = arkret_schema_conformance::default_spec_artifacts_dir()
            .context("schema artifacts absent")?;
        let mut registry =
            arkret_schema_conformance::schema_registry_from_default_spec_artifacts()?
                .context("schema registry absent")?;
        let mut documents = std::collections::BTreeSet::new();
        for (operation, request_member, response_member) in [
            (
                ServiceOperationId::GATE_ACCOUNT_ERASURE_REQUEST_COMMAND_RECOVER_V1,
                Some("holder_public_key"),
                Some("read_grant"),
            ),
            (
                ServiceOperationId::GATE_ACCOUNT_ERASURE_REQUEST_RESOURCE_GET_V1,
                None,
                Some("erasure_state"),
            ),
            (
                ServiceOperationId::SELF_AGENT_ACTION_REQUEST_READ_LIST_V1,
                None,
                Some("requests"),
            ),
            (
                ServiceOperationId::SELF_AGENT_ACTION_REQUEST_COMMAND_SETTLE_V1,
                Some("request_id"),
                Some("decision"),
            ),
            (
                ServiceOperationId::PEER_AGENT_ACTION_REQUEST_COMMAND_SETTLE_V1,
                Some("attestation"),
                Some("decision"),
            ),
        ] {
            let descriptor = ServiceOperationId::from_wire(operation)
                .context("operation absent")?
                .descriptor();
            assert_eq!(
                descriptor.request_schema_ref.is_some(),
                request_member.is_some(),
                "{operation}"
            );
            for (reference, member) in [
                (descriptor.request_schema_ref, request_member),
                (
                    Some(
                        descriptor
                            .response_schema_ref
                            .context("response schema absent")?,
                    ),
                    response_member,
                ),
            ] {
                let Some(reference) = reference else { continue };
                let (identifier, document) = operation_schema_document(&artifacts, reference)?;
                let pointer = reference
                    .split_once('#')
                    .context("schema fragment absent")?
                    .1;
                let shape = document
                    .pointer(pointer)
                    .context("unresolved schema fragment")?;
                if let Some(field) = member {
                    assert!(
                        shape["required"]
                            .as_array()
                            .context("required members absent")?
                            .iter()
                            .any(|v| v == field),
                        "{operation} requires {field}"
                    );
                } else {
                    assert_eq!(
                        shape["oneOf"]
                            .as_array()
                            .context("finality alternatives absent")?
                            .len(),
                        2
                    );
                }
                let id = document["$id"]
                    .as_str()
                    .context("missing schema id")?
                    .to_owned();
                if documents.insert(id.clone()) {
                    registry.register(id, document);
                }
                assert!(registry.schema(&identifier).is_some());
                assert!(
                    registry
                        .validate_value(&identifier, &serde_json::json!({}))
                        .is_err(),
                    "{operation} accepts an empty body"
                );
            }
        }
        Ok(())
    }
}

fn validate_exchange_schemas(
    observations: &NativeOperationObservations,
    required: &[&str],
) -> Result<()> {
    let obligations: Value = serde_json::from_str(OBLIGATIONS)?;
    let rows = obligations["operations"]
        .as_array()
        .context("native obligations absent")?;
    let mut selected = required
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    for exchange in &observations.exchanges {
        if rows
            .iter()
            .any(|row| row["operation_id"] == exchange.operation_id.as_str())
        {
            selected.insert(exchange.operation_id.as_str());
        }
    }
    for identifier in &selected {
        ensure!(
            rows.iter().any(|row| row["operation_id"] == *identifier),
            "native operation obligation missing: {identifier}"
        );
    }
    validate_registered_exchange_schemas(observations, &selected.into_iter().collect::<Vec<_>>())
}

/// Canonical operation/schema validation only; this does not award native coverage.
pub(crate) fn validate_registered_exchange_schemas(
    observations: &NativeOperationObservations,
    required: &[&str],
) -> Result<()> {
    verify_native_issuer_bindings(observations)?;
    let mut registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()?
        .context("native operation schemas are unavailable")?;
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir()
        .context("native operation schema artifacts are unavailable")?;
    let mut documents = std::collections::BTreeSet::new();
    // A symbolic registry id can already name one fragment. Validate each
    // operation's exact JSON Pointer using its normative document's own $id.
    let mut validate = |reference: &str, value: &Value| -> Result<()> {
        let (identifier, document) = operation_schema_document(&artifacts, reference)?;
        let document_id = document["$id"]
            .as_str()
            .context("schema document id absent")?
            .to_owned();
        if documents.insert(document_id.clone()) {
            registry.register(document_id, document);
        }
        registry.validate_value(&identifier, value)?;
        Ok(())
    };
    for identifier in required
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
    {
        let descriptor = arkret_wire::ServiceOperationId::from_wire(identifier)
            .context("native operation is not registered")?
            .descriptor();
        let matching = observations
            .exchanges
            .iter()
            .filter(|row| row.operation_id.as_str() == identifier)
            .collect::<Vec<_>>();
        ensure!(
            !matching.is_empty(),
            "no successful actual request for {identifier}"
        );
        for row in matching {
            let request_bytes = arkret_canonical::base64url_decode(&row.request_json_base64url)?;
            if let Some(reference) = descriptor.request_schema_ref {
                validate(reference, &row.request_body)?;
                ensure!(
                    serde_json::from_slice::<Value>(&request_bytes)? == row.request_body,
                    "request bytes differ from observed input"
                );
            } else {
                ensure!(
                    request_bytes.is_empty() && row.request_body.is_null(),
                    "bodyless operation carried invented request JSON"
                );
            }
            if row.operation_id.descriptor().success_shape_kind == "empty_response" {
                ensure!(
                    descriptor.response_schema_ref.is_none()
                        && row.response_body.is_null()
                        && row.decoded_response_bytes_base64url.is_empty(),
                    "empty response carried invented JSON"
                );
            } else {
                validate(
                    descriptor
                        .response_schema_ref
                        .context("typed response schema absent")?,
                    &row.response_body,
                )?;
                ensure!(
                    serde_json::from_slice::<Value>(&arkret_canonical::base64url_decode(
                        &row.decoded_response_bytes_base64url
                    )?)? == row.response_body,
                    "response bytes differ from observed output"
                );
            }
        }
    }
    Ok(())
}

fn original_exchange<'a>(
    observations: &'a NativeOperationObservations,
    operation: &str,
) -> Result<&'a cotest_test_support::operation_observation::ObservedOperationExchange> {
    observations
        .exchanges
        .iter()
        .find(|row| row.operation_id.as_str() == operation)
        .context("native exchange absent")
}

fn native_station_resolution(
    observations: &NativeOperationObservations,
    service: &arkret_wire::DidCoreId,
    at: arkret_canonical::Timestamp,
) -> Result<arkret_models_identity::AuthenticatedServiceResolution> {
    for material in &observations.accepted_identity_material {
        let resolution: arkret_models_identity::AuthenticatedServiceResolution =
            serde_json::from_value(material["station_resolution"].clone())?;
        if resolution.service_id != *service {
            continue;
        }
        ensure!(
            resolution.service_kind == arkret_wire::ServiceKind::Station.as_str(),
            "native authority is not an admitted Station"
        );
        arkret_identity::verify_authenticated_service_resolution_history(&resolution, service, at)?;
        return Ok(resolution);
    }
    anyhow::bail!("native request has no independently admitted exact Station history")
}

fn verify_native_issuer_bindings(observations: &NativeOperationObservations) -> Result<()> {
    let expected = observations
        .accepted_identity_material
        .iter()
        .map(|material| {
            serde_json::from_value::<arkret_models_identity::AuthenticatedServiceResolution>(
                material["station_resolution"].clone(),
            )
            .map(|resolution| resolution.service_id)
        })
        .collect::<std::result::Result<std::collections::BTreeSet<_>, _>>()?;
    ensure!(
        !expected.is_empty() && observations.issuer_bindings.len() == expected.len(),
        "native authority requires one actual AA original binding for every admitted Station"
    );
    let mut actual = std::collections::BTreeSet::new();
    for binding in &observations.issuer_bindings {
        let floor = crate::scenarios::_helpers::native_issuer_binding::verify(binding)?;
        let admitted = native_station_resolution(
            observations,
            &floor.service_id,
            arkret_canonical::Timestamp::now(),
        )?;
        arkret_identity::verify_service_resolution_floor(&admitted, &floor)?;
        ensure!(
            actual.insert(floor.service_id),
            "duplicate native issuer binding"
        );
    }
    ensure!(
        actual == expected,
        "native AA original binding names a different Station"
    );
    Ok(())
}

fn native_station_key(
    observations: &NativeOperationObservations,
    method: &arkret_wire::DidUrl,
    at: arkret_canonical::Timestamp,
) -> Result<arkret_signatures::PublicKeyMaterial> {
    let did = arkret_identity::verification_method_did(method.as_str())?;
    let service = arkret_identifiers::project_did_to_core_id(&did)?;
    let resolution = native_station_resolution(observations, &service, at)?;
    ensure!(
        resolution.normalized_did_document.id == did,
        "native signer differs from its independently admitted Station"
    );
    for material in &observations.accepted_identity_material {
        let history: arkret_models_identity::WebvhHistory =
            serde_json::from_value(material["account_authority_history"].clone())?;
        if history.did != did {
            continue;
        }
        let point =
            arkret_signatures::webvh::validate_webvh_history_at(&did, &history.entries, at)?;
        let document: arkret_identity::W3cDidDocument = serde_json::from_value(point.document)?;
        arkret_identity::validate_verification_method_relationship(
            &document,
            method,
            &did,
            arkret_identity::DidVerificationRelationship::AssertionMethod,
        )?;
        return Ok(arkret_identity::public_key_material_from_document(
            &document, method,
        )?);
    }
    anyhow::bail!("native signer has no exact admitted historical key source")
}

fn verify_native_station_keypackage_signature(
    observations: &NativeOperationObservations,
    signature: &arkret_models_crypto::KeyOperationSignature,
    at: arkret_canonical::Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let method =
        arkret_wire::DidUrl::new(signature.kid.as_str().to_owned()).map_err(anyhow::Error::msg)?;
    let arkret_signatures::PublicKeyMaterial::Ed25519Raw { bytes: key } =
        native_station_key(observations, &method, at)?
    else {
        anyhow::bail!("native receipt requires Ed25519");
    };
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &key.try_into()
            .map_err(|_| anyhow::anyhow!("native receipt key length"))?,
        method.as_str(),
        bytes,
        signature,
    )?;
    Ok(())
}

fn verify_native_station_http_request(
    observations: &NativeOperationObservations,
    exchange: &cotest_test_support::operation_observation::ObservedOperationExchange,
    additional: &[arkret_signatures::http_signature::Component],
) -> Result<arkret_signatures::http_signature::SignatureInput> {
    use arkret_signatures::http_signature::{
        self as http, Component, ContentDigest, SignedRequestParts,
    };
    use base64::Engine as _;
    let headers = &exchange.explicit_request_headers;
    let field = |name: &str| {
        headers
            .get(name)
            .with_context(|| format!("native signed header {name}"))
    };
    let input = http::parse_signature_input(field("signature-input")?)?;
    let mut required = vec![
        Component::Method,
        Component::TargetUri,
        Component::Authority,
        Component::Header("source-service-id".into()),
        Component::Header("destination-service-id".into()),
    ];
    let raw = arkret_canonical::base64url_decode(&exchange.request_json_base64url)?;
    let digest = if exchange.method == "GET" {
        ensure!(
            raw.is_empty()
                && !headers.contains_key("content-digest")
                && !input.covers_all(&[Component::Header("content-digest".into())]),
            "bodyless GET must omit the content digest"
        );
        None
    } else {
        ensure!(
            !raw.is_empty(),
            "native request is missing its signed entity"
        );
        required.push(Component::Header("content-digest".into()));
        let digest = ContentDigest::parse(field("content-digest")?)?;
        http::verify_content_digest(&digest, &raw)?;
        Some(digest.wire_value)
    };
    if headers.contains_key("idempotency-key") {
        required.push(Component::Header("idempotency-key".into()));
    }
    if headers.contains_key("source-trust-domain")
        || headers.contains_key("destination-trust-domain")
    {
        for name in ["source-trust-domain", "destination-trust-domain"] {
            field(name)?;
            required.push(Component::Header(name.into()));
        }
    }
    ensure!(
        input.algorithm == "ed25519" && input.covers_all(&required) && input.covers_all(additional),
        "native request lost its exact signed identity or operation"
    );
    let url: reqwest::Url = exchange.url.parse()?;
    let authority = url.port().map_or_else(
        || url.host_str().unwrap_or_default().to_owned(),
        |port| format!("{}:{port}", url.host_str().unwrap_or_default()),
    );
    let bytes = http::canonical_message(
        &SignedRequestParts {
            method: exchange.method.clone(),
            target_uri: exchange.url.clone(),
            authority,
            path: url.path().into(),
            headers: headers
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            body_digest: digest,
        },
        &input,
    )?;
    let method = arkret_wire::DidUrl::new(&input.key_id).map_err(anyhow::Error::msg)?;
    let did = arkret_identity::verification_method_did(method.as_str())?;
    let source = arkret_identifiers::project_did_to_core_id(&did)?;
    ensure!(
        field("source-service-id")? == source.as_str()
            && arkret_wire::ServiceOperationId::from_http_request(&exchange.method, url.path())
                == Some(exchange.operation_id),
        "native transport substituted its accepted source or route binding"
    );
    let created =
        arkret_canonical::Timestamp::from_parts(input.created, 0).context("native signing time")?;
    let destination = arkret_wire::DidCoreId::new(field("destination-service-id")?)
        .map_err(anyhow::Error::msg)?;
    let receiver = native_station_resolution(observations, &destination, created)?;
    let endpoint: reqwest::Url = receiver.projection()?.base_url.parse()?;
    ensure!(
        url.origin() == endpoint.origin()
            && url
                .path()
                .starts_with(endpoint.path().trim_end_matches('/')),
        "native destination URL is outside its independently verified service route"
    );
    let key = native_station_key(observations, &method, created)?;
    let signature = http::parse_signature_header(field("signature")?, &input.label)?;
    http::verify_signature(
        &bytes,
        &base64::engine::general_purpose::STANDARD.encode(signature),
        &ed25519_dalek::VerifyingKey::from_bytes(&key.ed25519_bytes()?)?,
    )?;
    let observed = exchange
        .observed_at
        .parse::<arkret_canonical::Timestamp>()?
        .as_second();
    ensure!(
        input.expires > input.created
            && input.expires - input.created <= 300
            && observed >= input.created - 1
            && observed <= input.expires,
        "native transport was not fresh at its actual execution"
    );
    Ok(input)
}

pub(crate) fn verify_native_station_commits(
    observations: &NativeOperationObservations,
    views: &[arkret_wire::CommittedEventFullView],
) -> Result<()> {
    let material = observations
        .accepted_identity_material
        .first()
        .context("verified PCR founding material absent")?;
    let history: arkret_models_identity::WebvhHistory =
        serde_json::from_value(material["account_authority_history"].clone())?;
    for view in views {
        view.validate_shape()?;
        view.commit.validate_content_address()?;
        view.event
            .verify_event_id_matches_content_with_digest_suite(
                arkret_canonical::DigestSuite::Sha256,
            )?;
        let did = arkret_identity::verification_method_did(
            view.commit.signature.verification_method.as_str(),
        )?;
        ensure!(
            did == history.did,
            "PCR commit signer differs from the verified native history"
        );
        let point = arkret_signatures::webvh::validate_webvh_history_at(
            &did,
            &history.entries,
            view.commit.signature.created_at,
        )?;
        let document: arkret_identity::W3cDidDocument = serde_json::from_value(point.document)?;
        arkret_identity::validate_verification_method_relationship(
            &document,
            &view.commit.signature.verification_method,
            &did,
            arkret_identity::DidVerificationRelationship::AssertionMethod,
        )?;
        let key = arkret_identity::public_key_material_from_document(
            &document,
            &view.commit.signature.verification_method,
        )?;
        arkret_signatures::detached_object::verify_detached_object_signature(
            &view.commit.signature,
            &arkret_canonical::canonical::unsigned_value(&view.commit, &["signature"])?,
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &key,
        )?;
    }
    Ok(())
}

fn verify_native_pcr_commits(
    observations: &NativeOperationObservations,
    views: &[arkret_wire::CommittedEventFullView],
) -> Result<()> {
    let material = observations
        .accepted_identity_material
        .first()
        .context("verified PCR founding material absent")?;
    let registration: arkret_models_kernel::account_operations::AccountRegisterRequestBody =
        serde_json::from_value(material["register_request"].clone())?;
    let genesis = &registration.identity_creation.pcr_genesis_unit.events[0];
    for view in views {
        ensure!(
            view.commit.stream_ref == genesis.stream_ref()?
                && view.commit.governance_generation == 0
                && view.commit.authority_ref
                    == arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                        genesis.event_id.clone()
                    ),
            "Human PCR commit changed its founding authority"
        );
    }
    verify_native_station_commits(observations, views)
}

async fn replay_original(
    deployment: &crate::harness::deployment::ActualAgentDeployment,
    original: &cotest_test_support::operation_observation::ObservedOperationExchange,
) -> Result<Value> {
    let crate::harness::ClientSession::Canonical { signing_key, .. } =
        deployment.controller.session()
    else {
        anyhow::bail!("native replay requires the original holder custody");
    };
    let mut proof_request =
        arkret_signatures::dpop::DpopProofRequest::new(&original.method, &original.url);
    let authorization = original.explicit_request_headers.get("authorization");
    if let Some(authorization) = authorization {
        proof_request = proof_request.access_token(
            authorization
                .strip_prefix("DPoP ")
                .context("original handoff auth changed")?,
        );
    }
    let proof = arkret_signatures::dpop::build_dpop_proof(&proof_request, signing_key)?.proof_jwt;
    let mut request = deployment
        .http
        .post(&original.url)
        .header("Content-Type", "application/json")
        .header("DPoP", proof)
        .body(arkret_canonical::base64url_decode(
            &original.request_json_base64url,
        )?);
    if let Some(authorization) = authorization {
        request = request.header("Authorization", authorization);
    }
    let response = request.send().await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    ensure!(
        status.is_success(),
        "native exact replay {} refused: {} {}",
        original.operation_id,
        status,
        String::from_utf8_lossy(&bytes)
    );
    let replay: Value = serde_json::from_slice(&bytes)?;
    ensure!(
        replay == original.response_body,
        "native exact replay changed {} original",
        original.operation_id
    );
    Ok(
        json!({"operation_id":original.operation_id,"status":status.as_u16(),"decoded_response_bytes_base64url":arkret_canonical::base64url_encode(&bytes)}),
    )
}

fn check_registration_oracle(request: &Value, outcome: &Value) -> Result<()> {
    use cotest_test_support::wire::validate_identity_creation_register_outcome as validate;
    let exchange = json!({"request": request, "outcome": outcome});
    ensure!(
        validate(exchange.clone())? == true,
        "registration oracle refused the accepted exchange"
    );

    let mut extra = exchange.clone();
    extra["outcome"]["pcr_genesis_commits"]
        .as_array_mut()
        .context("PCR commits")?
        .push(Value::Null);
    ensure!(
        validate(extra).is_err(),
        "registration oracle filtered an extra PCR slot"
    );

    // Recompute the content address so only the chain link is wrong at the SDK boundary.
    let mut detached = exchange;
    let commits = &mut detached["outcome"]["pcr_genesis_commits"];
    let mut policy: arkret_wire::StreamCommit = serde_json::from_value(commits[2].clone())?;
    policy.previous_commit_ref = Some(serde_json::from_value(commits[0]["commit_id"].clone())?);
    policy.commit_id = arkret_identifiers::StreamCommitId::from_digest(
        arkret_canonical::canonical::sha256_bytes(policy.canonical_id_bytes()?),
    );
    policy.validate_content_address()?;
    commits[2] = json!(policy);
    ensure!(
        validate(detached).is_err(),
        "registration oracle accepted a policy that skipped device authorization"
    );
    Ok(())
}

pub async fn account_identity_creation() -> Result<()> {
    validate_registered_schema_bindings()?;
    let (deployment, mut observations) = observe(
        cotest_test_support::operation_observation::retry_live_handoff(
            crate::harness::deployment::actual_agent_deployment(
                "native-operation-account-creation",
            ),
        ),
    )
    .await;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory)?;
        let name = format!(
            "attempt-account-identity-creation-{}.json",
            arkret_canonical::Timestamp::now().as_millisecond()
        );
        std::fs::write(
            directory.join(name),
            serde_json::to_vec_pretty(&json!({
                "status":"observed_not_verified", "observations":observations,
            }))?,
        )?;
    }
    let deployment = deployment?;
    let original_registration = original_exchange(&observations, ACCOUNT_CREATION[1])?;
    let authorization = original_registration.explicit_request_headers["authorization"].clone();
    let crate::harness::ClientSession::Canonical { signing_key, .. } =
        deployment.controller.session()
    else {
        anyhow::bail!("native onboarding requires the founding holder custody");
    };
    let url = format!(
        "{}/_arkret/gate/account/onboarding",
        deployment.coauth.base_url()
    );
    let proof = arkret_signatures::dpop::build_dpop_proof(
        &arkret_signatures::dpop::DpopProofRequest::new("GET", &url).access_token(
            authorization
                .strip_prefix("DPoP ")
                .context("handoff token absent")?,
        ),
        signing_key.as_ref(),
    )?
    .proof_jwt;
    let (onboarding, observed) = observe(
        cotest_test_support::operation_observation::send_json_exchange(
            ACCOUNT_CREATION[2],
            deployment
                .http
                .get(url)
                .header("Authorization", authorization)
                .header("DPoP", proof),
        ),
    )
    .await;
    let onboarding: arkret_models_identity::AccountOnboardingState =
        serde_json::from_value(onboarding?)?;
    onboarding.validate()?;
    let arkret_models_identity::AccountHandoffBinding::Bound {
        principal_id, did, ..
    } = &onboarding.binding
    else {
        anyhow::bail!("native onboarding did not observe the completed identity binding");
    };
    ensure!(
        *principal_id == deployment.account.principal_id
            && *did
                == deployment
                    .controller
                    .principal
                    .as_ref()
                    .context("accepted principal absent")?
                    .did,
        "native onboarding resolved another principal"
    );
    observations.exchanges.extend(observed.exchanges);
    validate_exchange_schemas(&observations, &ACCOUNT_CREATION)?;
    ensure!(
        !observations.accepted_identity_material.is_empty(),
        "HTTP success alone is not authority evidence"
    );
    let handoff = original_exchange(&observations, ACCOUNT_CREATION[0])?;
    let registration = original_exchange(&observations, ACCOUNT_CREATION[1])?;
    ensure!(
        json!(onboarding.handoff_request_id) == handoff.request_body["request_id"]
            && json!(onboarding.account_subject) == handoff.response_body["account_subject"],
        "onboarding changed the authenticated handoff binding"
    );
    let accepted: arkret_models_kernel::account_operations::AccountRegisterResponseBody =
        serde_json::from_value(registration.response_body.clone())?;
    ensure!(
        accepted.issued_session.account_id == deployment.account,
        "issuer returned another account"
    );
    check_registration_oracle(&registration.request_body, &registration.response_body)?;
    let retry = observations
        .exchanges
        .iter()
        .filter(|r| {
            r.operation_id == handoff.operation_id
                && r.request_json_base64url == handoff.request_json_base64url
        })
        .nth(1)
        .context("live handoff replay absent")?;
    ensure!(
        retry.response_body == handoff.response_body,
        "live handoff replay changed its original"
    );
    let replays = [
        json!({"operation_id":retry.operation_id,"status":retry.response_status,"decoded_response_bytes_base64url":retry.decoded_response_bytes_base64url}),
        replay_original(&deployment, registration).await?,
    ];

    let request_id = handoff.request_body["request_id"]
        .as_str()
        .context("handoff request id absent")?
        .strip_prefix("ak:request:")
        .context("invalid handoff request id")?
        .to_owned();
    let database = deployment.coauth.pg.connect_url.clone();
    let ledger=tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
        let attempt=db.query_one("SELECT to_jsonb(a), canonical_outcome FROM account_handoff_creation_attempts a WHERE request_id::text=$1 AND state='committed'",&[&request_id])?;
        let original:Vec<u8>=attempt.get(1);
        let grant:Value=db.query_one("SELECT to_jsonb(g) FROM account_handoff_grants g WHERE request_id::text=$1",&[&request_id])?.get(0);
        let lease:Value=db.query_one("SELECT to_jsonb(l) FROM identity_creation_leases l WHERE local_account_id=(SELECT local_account_id FROM account_handoff_grants WHERE request_id::text=$1)",&[&request_id])?.get(0);
        let challenges=db.query("SELECT to_jsonb(c) FROM identity_binding_challenges c WHERE lease_id=$1",&[&lease["lease_id"].as_str().context("missing identity lease")?])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>();
        let sessions=db.query("SELECT to_jsonb(g) FROM oauth_session_grants g",&[])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>();
        Ok(json!({"handoff_attempt":attempt.get::<_,Value>(0),"handoff_original_bytes_base64url":arkret_canonical::base64url_encode(&original),"handoff_original":serde_json::from_slice::<Value>(&original)?,"handoff_grant":grant,"identity_creation_lease":lease,"identity_binding_challenges":challenges,"issued_session_originals":sessions}))
    }).await??;
    ensure!(
        ledger["handoff_original"] == handoff.response_body,
        "handoff response is not the issuer's original durable result"
    );
    ensure!(
        ledger["handoff_grant"]["account_handoff_grant"]
            == handoff.response_body["account_handoff_grant"],
        "handoff credential differs from the issuer ledger"
    );
    ensure!(
        ledger["identity_creation_lease"]["state"] == "completed",
        "identity creation did not complete natively"
    );
    let sessions = ledger["issued_session_originals"]
        .as_array()
        .context("issuer originals absent")?;
    ensure!(
        sessions.len() == 1
            && sessions[0]["session_grant"]
                .as_str()
                .is_some_and(|sealed| sealed.starts_with("sg1:"))
            && sessions[0]["credential_digest"]
                == format!(
                    "\\x{}",
                    arkret_canonical::sha256_hex(
                        accepted.issued_session.session_grant.as_str().as_bytes()
                    )
                ),
        "registration replay minted another credential or lost the issuer original"
    );
    ensure!(
        ledger["identity_creation_lease"]["register_outcome"]["sealed"]
            .as_str()
            .is_some_and(|v| v.starts_with("sg1:"))
            && ledger["identity_creation_lease"]["register_outcome"]["outcome_digest"]
                == arkret_canonical::canonical_sha256(&registration.response_body)?,
        "register response is not the issuer's exact accepted outcome"
    );
    let lease = &ledger["identity_creation_lease"];
    let creation = &registration.request_body["identity_creation"];
    ensure!(
        lease["lease_id"].is_string()
            && lease["lease_id"] == creation["identity_creation_lease_handle"]
            && lease["fence"].as_u64().is_some()
            && lease["fence"] == creation["lease_fence"]
            && lease["reserved_registration_anchor_digest"].is_string()
            && lease["reserved_registration_anchor_digest"]
                == creation["control_proof"]["registration_anchor_digest"]
            && lease["register_request_digest"]
                == json!(arkret_canonical::canonical_sha256(
                    &registration.request_body
                )?),
        "registration did not consume the exact handoff lease, fence and registration anchor"
    );
    let audit = deployment
        .controller
        .sdk()
        .principal_resolution_audit(
            &arkret_models_identity::PrincipalResolutionAuditRequestBody::new(
                deployment.account.clone(),
            ),
        )
        .await?;
    let proof = observations
        .accepted_identity_material
        .iter()
        .find(|proof| proof["register_response"] == registration.response_body)
        .context("independently verified registration original absent")?;
    let request: arkret_models_kernel::account_operations::AccountRegisterRequestBody =
        serde_json::from_value(proof["register_request"].clone())?;
    let creation = &request.identity_creation;
    let hosting: arkret_deployment_contracts::webvh::WebvhReceipt =
        serde_json::from_value(lease["hosting_receipt"].clone())
            .context("Station hosting receipt absent or malformed")?;
    hosting.validate_for_request(&arkret_deployment_contracts::webvh::WebvhAdmitRequest {
        account_authority_id: deployment.station.service_id().clone(),
        anchor: creation.principal_registration_anchor.clone(),
    })?;
    ensure!(
        lease["pcr_genesis_outcome"].is_object(),
        "PCR admission original absent"
    );
    ensure!(
        audit.principal_genesis_event == creation.pcr_genesis_unit.events[0]
            && audit.founding_device_authorize_event == creation.pcr_genesis_unit.events[1]
            && audit.initial_recovery_policy_event == *creation.pcr_genesis_unit.initial_policy()
            && audit.genesis_commits == accepted.pcr_genesis_commits,
        "Station readback differs from the issuer's accepted originals"
    );
    let result = json!({"case":"account_identity_creation","scope":ACCOUNT_CREATION,
        "observations":observations,"authority_originals":ledger,"station_readback":audit,"exact_replays":replays,"onboarding":onboarding,
        "processes":[deployment.coauth.server.native_process_identity()?,deployment.station.native_process_identity()?]});
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        let path = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&path)?;
        std::fs::write(
            path.join("account-identity-creation.json"),
            serde_json::to_vec_pretty(&result)?,
        )?;
    }
    for identifier in ACCOUNT_CREATION {
        println!("native operation contract passed: {identifier}");
    }
    Ok(())
}

mod push_gateway;

pub async fn push_gateway() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(push_gateway::run).await
}

mod mimi_proxy_download;

pub async fn mimi_proxy_download() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(mimi_proxy_download::run).await
}

pub async fn recovery_handoff() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(recovery_handoff_contract).await
}

async fn recovery_handoff_contract() -> Result<()> {
    use crate::harness::deployment::actual_agent_deployment;
    const SCOPE: [&str; 4] = [
        "ak.peer.realm_authority.command.handoff.v1",
        "ak.self.mls.content_recovery.resource.get.v1",
        "ak.peer.mls.recovery_scope.command.reconcile.v1",
        "ak.self.mls.recovery_scope.command.reconcile.v1",
    ];
    let (result, mut observations) = observe(crate::harness::heap_future(|| async {
        let mut governor = actual_agent_deployment("contract-governor").await?;
        let home = actual_agent_deployment("contract-home").await?;
        let mut successor = actual_agent_deployment("contract-successor").await?;
        let outgoing = governor.station.install_service_route_relay().await?;
        let incoming = successor.station.install_service_route_relay().await?;
        let mut processes = Vec::new();
        crate::conformance::recovery_transaction_faults::run_availability(
            "three_station_recovery_scope_handoff",
            governor,
            home,
            successor,
            Some(&mut processes),
        )
        .await?;
        let exchanges = outgoing
            .operation_observations()
            .exchanges
            .into_iter()
            .chain(incoming.operation_observations().exchanges)
            .collect::<Vec<_>>();
        Ok::<_, anyhow::Error>((processes, exchanges))
    }))
    .await;
    let (processes, exchanges) = result?;
    observations.exchanges.extend(exchanges);
    validate_exchange_schemas(&observations, &SCOPE)?;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        let artifact = json!({"case":"recovery_handoff","scope":SCOPE,
            "observations":observations,"processes":processes});
        std::fs::write(
            std::path::PathBuf::from(directory).join("recovery-handoff.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}

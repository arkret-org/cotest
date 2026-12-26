//! Transport discovery and RFC 9421 freshness/key isolation on real Stations.

use anyhow::{Context, Result, ensure};
use arkret_signatures::http_signature::{
    SignedRequestParts, canonical_message, format_signature_input_component_list,
    parse_signature_input, sign_message,
};
use reqwest::{Request, StatusCode};

use super::human_device_producer_live::submit_and_expect_commit;
use crate::harness::ArkretServer;
use crate::harness::deployment::actual_agent_deployment;

fn resign(
    request: &mut Request,
    source: &ArkretServer,
    expired: bool,
    wrong_key: bool,
) -> Result<()> {
    let parsed = parse_signature_input(request.headers()["signature-input"].to_str()?)?;
    let created = arkret_canonical::Timestamp::now().as_second() - if expired { 600 } else { 0 };
    let nonce =
        arkret_signatures::http_signature::fresh_transport_nonce().expect("transport randomness");
    let input = format!(
        "{};created={created};expires={};nonce=\"{nonce}\";keyid=\"{}\";alg=\"ed25519\"",
        format_signature_input_component_list("sig1", &parsed.covered_components)?,
        created + 300,
        parsed.key_id
    );
    let parts = SignedRequestParts {
        method: request.method().to_string(),
        target_uri: request.url().to_string(),
        authority: request.url()[url::Position::BeforeHost..url::Position::AfterPort].to_owned(),
        path: request.url().path().to_owned(),
        headers: request
            .headers()
            .iter()
            .map(|(k, v)| Ok((k.to_string(), v.to_str()?.to_owned())))
            .collect::<Result<_>>()?,
        body_digest: Some(request.headers()["content-digest"].to_str()?.to_owned()),
    };
    let bytes = canonical_message(&parts, &parse_signature_input(&input)?)?;
    let key = if wrong_key {
        ed25519_dalek::SigningKey::from_bytes(&[0xa9; 32])
    } else {
        source.federation_signing_key()?
    };
    request
        .headers_mut()
        .insert("signature-input", input.parse()?);
    request.headers_mut().insert(
        "signature",
        format!("sig1=:{}:", sign_message(&bytes, &key)).parse()?,
    );
    Ok(())
}

pub async fn transport_negotiation_api_migration() -> Result<()> {
    let mut source_deployment = actual_agent_deployment("api-transport-source").await?;
    let mut recipient_deployment = actual_agent_deployment("api-transport-recipient").await?;
    ensure!(
        source_deployment.station.owned_database_url()
            != recipient_deployment.station.owned_database_url(),
        "transport Stations shared a database"
    );
    source_deployment
        .station
        .restart_with_federation_mesh(&[recipient_deployment.station.url("")])
        .await?;
    recipient_deployment
        .station
        .restart_with_federation_mesh(&[source_deployment.station.url("")])
        .await?;
    let source = &source_deployment.station;
    let recipient = &recipient_deployment.station;
    for station in [source, recipient] {
        let describe: arkret_models_discovery::ServiceDescribe = station
            .http()
            .get(station.url("/_arkret/describe?service_kind=station"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let value = serde_json::to_value(describe)?;
        ensure!(
            value["service_id"] == station.service_id().as_str()
                && value["transport_bindings"]
                    .as_array()
                    .context("transport bindings")?
                    .iter()
                    .any(|b| b["kind"] == "http_json"),
            "Station did not advertise its HTTP binding"
        );
    }
    let alice = &source_deployment.controller;
    let account = &source_deployment.account;
    let realm = alice.create_realm("transport accepted source").await?;
    let strand = alice.default_strand_id(&realm)?;
    let event = alice
        .author_event(
            &realm,
            "ak.message.create",
            crate::harness::message_create_text_payload(&strand, "transport source")?,
        )
        .await?;
    let commit = submit_and_expect_commit(alice, account, &alice.device_id, &event).await?;
    let body = super::fanout_route_miss_live::replication_body(alice, &event, &commit).await?;
    let mut unsigned = recipient.signed_peer_post_request_with_idempotency_key(
        source,
        "/_arkret/peer/events",
        &body,
        recipient.service_id(),
        None,
    )?;
    unsigned.headers_mut().remove("signature");
    unsigned.headers_mut().remove("signature-input");
    let unsigned = recipient.http().execute(unsigned).await?;
    ensure!(
        unsigned.status().is_client_error() && unsigned.status() != StatusCode::NOT_FOUND,
        "peer submit route did not reject unsigned input"
    );
    let mut errors = Vec::new();
    for (expired, wrong_key, code, reason) in [
        (
            true,
            false,
            "auth_expired",
            arkret_wire::ReasonCode::SIGNATURE_WINDOW_INVALID,
        ),
        (
            false,
            true,
            "signature_invalid",
            arkret_wire::ReasonCode::HTTP_SIGNATURE_INVALID,
        ),
    ] {
        let mut request = recipient.signed_peer_post_request_with_idempotency_key(
            source,
            "/_arkret/peer/events",
            &body,
            recipient.service_id(),
            None,
        )?;
        resign(&mut request, source, expired, wrong_key)?;
        let response = recipient.http().execute(request).await?;
        ensure!(
            response.status() == StatusCode::UNAUTHORIZED,
            "invalid transport signature did not fail at authentication"
        );
        let raw = response.text().await?;
        let problem: arkret_wire::Problem = serde_json::from_str(&raw)?;
        ensure!(
            problem.status == 401 && problem.code() == code && problem.diagnostic_code() == reason,
            "expected 401 {code} + {reason}, got {} {} + {}",
            problem.status,
            problem.code(),
            problem.diagnostic_code()
        );
        for hint in [
            "key_rotation_hint",
            "signature_expired",
            "unknown_keyid",
            "valid_from",
            "current_keyid",
        ] {
            ensure!(
                !raw.contains(hint),
                "transport leaked a private signature cause"
            );
        }
        errors.push(problem.detail);
    }
    ensure!(
        errors[0] == errors[1],
        "transport signature failures exposed different public detail"
    );
    let request = recipient.signed_peer_post_request_with_idempotency_key(
        source,
        "/_arkret/peer/events",
        &body,
        recipient.service_id(),
        None,
    )?;
    let response = recipient.http().execute(request).await?;
    let status = response.status();
    let text = response.text().await?;
    let problem = serde_json::from_str::<arkret_wire::Problem>(&text).ok();
    ensure!(
        status != StatusCode::UNAUTHORIZED
            || problem.as_ref().map(|p| &p.detail) != Some(&errors[0]),
        "fresh correct signature did not clear the transport authentication gate"
    );
    println!(
        "transport: two real Stations, accepted source, freshness and wrong-key refusal, uniform public detail, fresh re-sign verified"
    );
    Ok(())
}

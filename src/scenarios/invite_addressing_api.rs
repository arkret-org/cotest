//! Typed invite addressing against two isolated real Stations.

use anyhow::{Context, Result, ensure};
use arkret_models_kernel::governance::invite_addressing::*;
use arkret_models_kernel::governance::realm_join_intake::{
    AuthorityLocatorSource, RealmJoinCandidate, RealmJoinCandidateServiceKind,
};
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::_helpers::native_account::NativeAccountProvisioner;
use super::human_device_producer_live::original_human_signer_source;
use super::invite_service_fanout_live::prepare_explicit_invite;
use crate::harness::deployment::actual_agent_deployment;
use crate::harness::{ArkretServer, CanonicalJsonBody, TestActorClient, expect_json};

mod locators;

async fn untouched(holder: &TestActorClient) -> Result<()> {
    let data = expect_json(holder.get("/_arkret/self/account-data"), StatusCode::OK).await?;
    ensure!(
        !data["account_data_entries"]
            .as_array()
            .context("account-data entries")?
            .iter()
            .any(|row| row["account_data_key"] == "ak.account.invite_delivery"),
        "low-trust delivery wrote holder invite-delivery state"
    );
    Ok(())
}

async fn peer(
    receiver: &ArkretServer,
    source: &ArkretServer,
    body: &InviteDeliveryRequestBody,
) -> Result<(StatusCode, Value)> {
    let (status, bytes) = receiver
        .signed_peer_post_with_idempotency_key(
            source,
            "/_arkret/peer/invites",
            &arkret_canonical::canonical_json_bytes(body)?,
            receiver.service_id(),
            Some(&format!("invite-addressing-{}", body.invite_event.event_id)),
        )
        .await?;
    Ok((status, serde_json::from_slice(&bytes)?))
}

async fn exercise(
    source: &ArkretServer,
    receiver: &ArkretServer,
    alice: &TestActorClient,
    holder: &TestActorClient,
    foreign: bool,
) -> Result<()> {
    let prepared = prepare_explicit_invite(
        alice,
        holder,
        if foreign {
            "foreign invite"
        } else {
            "local invite"
        },
    )
    .await?;
    let mut request = prepared.request;
    request.invite_address.account_id.station_id = receiver.service_id().clone();
    let accepted =
        super::mls_lifecycle_live::accepted_full_view(alice, &prepared.invite_id.event_id())
            .await?;
    let event = accepted.event.clone();
    let commit = accepted.commit.clone();
    let realm = event.require_realm_id()?.to_string();
    let (fact, bundle) = original_human_signer_source(alice, &event, &commit).await?;
    let body = InviteDeliveryRequestBody::new(
        event.clone(),
        commit.clone(),
        fact,
        vec![RealmJoinCandidate {
            service_kind: RealmJoinCandidateServiceKind::Station,
            service_id: source.service_id().clone(),
            endpoint_url: None,
            source: AuthorityLocatorSource::Invite,
        }],
        request.invite_address.clone(),
        request.introduction_evidence.delivery_evidence()?,
        vec![bundle],
    )?;
    untouched(holder).await?;
    let (status, outcome) = peer(receiver, source, &body).await?;
    ensure!(
        status == StatusCode::OK
            && outcome["status"] == "deferred"
            && outcome.get("disclosed_outcome").is_none(),
        "low-trust peer delivery was not opaque: {status} {outcome}"
    );
    let received = outcome["received_at"]
        .as_str()
        .context("delivery receipt time")?;
    arkret_canonical::parse_timestamp_canonical(received)?;
    untouched(holder).await?;
    if foreign {
        let response = holder
            .get(&format!("/_arkret/self/realms/{realm}/links"))
            .send()
            .await?;
        ensure!(
            response.status() == StatusCode::NOT_FOUND,
            "first contact disclosed foreign Realm history"
        );
        for schema_mutation in 0..2 {
            let mut wire = serde_json::to_value(&body)?;
            if schema_mutation == 0 {
                wire.as_object_mut()
                    .context("delivery object")?
                    .remove("endpoint_auth_bundles");
            } else {
                let single = wire["endpoint_auth_bundles"][0].clone();
                wire["endpoint_auth_bundles"] = json!([single.clone(), single]);
            }
            let (status, bytes) = receiver
                .signed_peer_post_with_idempotency_key(
                    source,
                    "/_arkret/peer/invites",
                    &arkret_canonical::canonical_json_bytes(&wire)?,
                    receiver.service_id(),
                    Some(&format!(
                        "{}-bundle-schema-{schema_mutation}",
                        body.invite_event.event_id
                    )),
                )
                .await?;
            let problem: arkret_wire::Problem = serde_json::from_slice(&bytes)?;
            ensure!(
                status == StatusCode::UNPROCESSABLE_ENTITY && problem.code() == "schema_violation",
                "malformed invite endpoint_auth_bundles {schema_mutation}: expected schema_violation, got {status} {}",
                problem.code()
            );
            untouched(holder).await?;
        }
        for mutation in 0..3 {
            let invalid = body.clone();
            let invalid_key = format!("{}-invalid-{mutation}", body.invite_event.event_id);
            // Keep the outer transport signature genuine; corrupt only the
            // original producer or governing authority material under test.
            let mut wire = serde_json::to_value(&invalid)?;
            match mutation {
                0 => {
                    let proof = &mut wire["invite_event"]["producer_proof"];
                    let signature = proof["signature"].as_str().context("producer signature")?;
                    proof["signature"] = json!(format!(
                        "{}{}",
                        if signature.starts_with('A') { "B" } else { "A" },
                        &signature[1..]
                    ));
                }
                1 => {
                    let method = wire["invite_event"]["producer_proof"]["verification_method"]
                        .as_str()
                        .context("producer method")?;
                    wire["invite_event"]["producer_proof"]["verification_method"] = json!(format!(
                        "{}#ak:device:01904100-0000-7000-8000-00000000ffff",
                        method.split('#').next().context("producer DID")?
                    ));
                }
                _ => {
                    let signature = wire["invite_commit"]["signature"]["signature"]
                        .as_str()
                        .context("commit signature")?;
                    wire["invite_commit"]["signature"]["signature"] = json!(format!(
                        "{}{}",
                        if signature.starts_with('A') { "B" } else { "A" },
                        &signature[1..]
                    ));
                }
            }
            let (status, bytes) = receiver
                .signed_peer_post_with_idempotency_key(
                    source,
                    "/_arkret/peer/invites",
                    &arkret_canonical::canonical_json_bytes(&wire)?,
                    receiver.service_id(),
                    Some(&invalid_key),
                )
                .await?;
            let problem: arkret_wire::Problem = serde_json::from_slice(&bytes)?;
            ensure!(
                status == StatusCode::UNAUTHORIZED && problem.code() == "signature_invalid",
                "tampered invite proof {mutation}: expected signature_invalid, got {status} {}",
                problem.code()
            );
            untouched(holder).await?;
        }
    } else {
        for _ in 0..2 {
            let outcome = expect_json(
                alice
                    .post("/_arkret/self/invites/dispatch")
                    .header(
                        "idempotency-key",
                        request
                            .invite_id
                            .as_ref()
                            .context("existing invitation")?
                            .as_str(),
                    )
                    .json(&request),
                StatusCode::OK,
            )
            .await?;
            ensure!(
                matches!(outcome["status"].as_str(), Some("deferred" | "duplicate"))
                    && outcome.get("disclosed_outcome").is_none(),
                "self-dispatch retry disclosed low-trust outcome"
            );
        }
        let mut absent = request.clone();
        let absent_id = alice
            .author_event(
                &realm,
                "ak.invite.create",
                serde_json::to_value(&event.payload)?,
            )
            .await?
            .event_id;
        absent.invite_id = Some(arkret_wire::InviteId::from_event_id(&absent_id));
        for (client, body) in [(alice, &absent), (holder, &request)] {
            let response = client
                .post("/_arkret/self/invites/dispatch")
                .header(
                    "idempotency-key",
                    body.invite_id
                        .as_ref()
                        .context("existing invitation")?
                        .as_str(),
                )
                .canonical_json(body)?
                .send()
                .await?;
            ensure!(
                response.status() == StatusCode::CONFLICT,
                "dispatch precondition accepted an absent Event or another actor"
            );
            let value: Value = response.json().await?;
            let problem: arkret_wire::Problem = serde_json::from_value(value.clone())?;
            ensure!(
                problem.code() == "failed_precondition" && value.get("reason_code").is_none(),
                "dispatch exposed a retired reason code"
            );
        }
        untouched(holder).await?;
    }
    Ok(())
}

pub async fn invite_addressing_api_migration() -> Result<()> {
    let mut first = actual_agent_deployment("api-invite-source").await?;
    let mut second = actual_agent_deployment("api-invite-recipient").await?;
    ensure!(
        first.station.owned_database_url() != second.station.owned_database_url(),
        "invite Stations shared a database"
    );
    first
        .station
        .restart_with_federation_mesh(&[second.station.base_url().to_string()])
        .await?;
    second
        .station
        .restart_with_federation_mesh(&[first.station.base_url().to_string()])
        .await?;
    let issuer = NativeAccountProvisioner::new(&first);
    let source = &first.station;
    let receiver = &second.station;
    let alice = &first.controller;
    let (local, _) = issuer
        .provision(
            source,
            "invite-local",
            "ak:device:01904100-0000-7000-8000-00000000a892",
        )
        .await?;
    let foreign = &second.controller;
    locators::exercise(source, alice).await?;
    exercise(source, source, alice, &local, false).await?;
    exercise(source, receiver, alice, foreign, true).await?;
    locators::dispatch(receiver, alice, foreign).await?;
    println!(
        "invite addressing: real locator lifecycle, opaque retries, dispatch preconditions, first-contact proof admission and zero holder-private writes verified"
    );
    Ok(())
}

//! Actual native Contact round and its authenticated peer CurrentRefresh.
use arkret_models_collaboration::contact_operations::*;
use arkret_models_collaboration::governance::peer_contact::{
    ContactIntroductionEvidence, PeerContactAddress,
};

use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::mls_lifecycle_live::Member;

const OP: &str = "ak.peer.contact.command.submit.v1";

pub(super) async fn run() -> Result<()> {
    let (result, observations) = observe(crate::harness::heap_future(|| async {
        let mut source = crate::harness::heap_future(|| {
            crate::harness::deployment::actual_agent_deployment("native-contact-source")
        })
        .await?;
        let mut target = crate::harness::heap_future(|| {
            crate::harness::deployment::actual_agent_deployment("native-contact-target")
        })
        .await?;
        ensure!(
            source.station.service_id() != target.station.service_id(),
            "native Contact requires two independent Station authorities"
        );
        source
            .station
            .restart_with_federation_mesh(&[target.station.url("")])
            .await?;
        target
            .station
            .restart_with_federation_mesh(&[source.station.url("")])
            .await?;
        let alice =
            super::mls_interop::member(source.controller.clone(), source.station.service_id())?;
        let bob =
            super::mls_interop::member(target.controller.clone(), target.station.service_id())?;
        let mut artifact = crate::harness::heap_future(|| {
            exercise(&source.station, &target.station, &alice, &bob)
        })
        .await?;
        artifact["processes"] = json!([
            source.coauth.server.native_process_identity()?,
            source.station.native_process_identity()?,
            target.coauth.server.native_process_identity()?,
            target.station.native_process_identity()?
        ]);
        Ok::<_, anyhow::Error>(artifact)
    }))
    .await;
    retain_attempt("peer-contacts", &observations)?;
    let mut artifact = result?;
    validate_exchange_schemas(&observations, &[OP])?;
    verify(&observations, &artifact)?;
    artifact["case"] = json!("peer_contacts");

    artifact["scope"] = json!([OP]);
    artifact["observations"] = json!(observations);
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("peer-contacts.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    println!("native operation contract passed: {OP}");
    Ok(())
}

async fn control_original(
    station: &ArkretServer,
    alice: &Member,
    request: &PeerContactSubmitRequestBody,
    idempotency_key: &arkret_wire::IdempotencyKey,
) -> Result<Value> {
    let database = station
        .owned_database_url()
        .context("owned Contact control database")?
        .to_owned();
    let actor = json!(arkret_wire::ActorId::service(
        alice.account.station_id.clone()
    ));
    let PeerContactSubmitRequestBody::CurrentRefresh { requester, .. } = request else {
        anyhow::bail!("not actual Contact current recovery")
    };
    let key = arkret_canonical::canonical_json_string(&(
        requester.contact_actor_id(),
        idempotency_key.as_str(),
    ))?;
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let row = db.query_one("SELECT to_jsonb(i) FROM idempotency_keys i WHERE authenticated_actor=$1 AND operation_id=$2 AND idempotency_key=$3", &[&actor, &OP, &key])?;
        Ok(row.get(0))
    }).await?
}

async fn original(station: &ArkretServer, alice: &Member, bob: &Member) -> Result<Value> {
    let database = station
        .owned_database_url()
        .context("owned native Contact database")?
        .to_owned();
    let a = alice.actor.to_string();
    let b = bob.actor.to_string();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let rows = db.query("SELECT to_jsonb(c) FROM contacts c WHERE (requester_id=$1 AND target_id=$2) OR (requester_id=$2 AND target_id=$1)", &[&a, &b])?;
        let [row] = rows.as_slice() else { anyhow::bail!("actual Contact pair has no unique durable original") };
        Ok(row.get(0))
    }).await?
}

async fn send(
    receiver: &ArkretServer,
    source: &ArkretServer,
    body: &PeerContactSubmitRequestBody,
    idempotency_key: &arkret_wire::IdempotencyKey,
    expected_status: reqwest::StatusCode,
) -> Result<Value> {
    let raw = arkret_canonical::canonical_json_bytes(body)?;
    let request = receiver.signed_peer_post_request_with_idempotency_key(
        source,
        "/_arkret/peer/contacts",
        &raw,
        receiver.service_id(),
        Some(idempotency_key.as_str()),
    )?;
    ensure!(
        request
            .headers()
            .get("idempotency-key")
            .is_some_and(|value| value == idempotency_key.as_str())
            && serde_json::to_value(body)?.get("idempotency_key").is_none(),
        "peer Contact requires an exact signed Idempotency-Key header"
    );
    let frozen = request
        .try_clone()
        .context("actual buffered peer Contact request")?;
    let response = receiver.http().execute(request).await?;
    let status = response.status();
    let raw = response.bytes().await?;
    cotest_test_support::operation_observation::record_response(
        Some(&frozen),
        status.as_u16(),
        &raw,
    )?;
    ensure!(
        status == expected_status,
        "native peer Contact: {status} {}",
        String::from_utf8_lossy(&raw)
    );
    Ok(serde_json::from_slice(&raw)?)
}

pub(super) async fn exercise(
    source: &ArkretServer,
    target: &ArkretServer,
    alice: &Member,
    bob: &Member,
) -> Result<Value> {
    let locator = crate::scenarios::contact_federation_live::issued_locator(&bob.client).await?;
    ensure!(
        locator.account_id == bob.account,
        "actual native locator changed its holder"
    );
    let (request_event, receipt_digest) = alice
        .client
        .request_contact_with_peer(
            ContactPeer::Human {
                account_id: bob.account.clone(),
            },
            ContactIntroductionEvidence::LocatorRef {
                principal_locator: locator.clone(),
            },
        )
        .await?;
    let incoming = crate::scenarios::contact_federation_live::wait_contact(
        &bob.client,
        &alice.actor,
        ContactState::PendingIncoming,
    )
    .await?;
    ensure!(
        incoming.request_event_ref.as_ref() == Some(&request_event.event_id),
        "target Contact lacks its actual native request"
    );
    bob.client.accept_contact(&alice.client).await?;
    let accepted_alice = crate::scenarios::contact_federation_live::wait_contact(
        &alice.client,
        &bob.actor,
        ContactState::Accepted,
    )
    .await?;
    let accepted_bob = crate::scenarios::contact_federation_live::wait_contact(
        &bob.client,
        &alice.actor,
        ContactState::Accepted,
    )
    .await?;
    let before = original(target, alice, bob).await?;
    let current: ContactPrivateState = serde_json::from_value(before["current_state"].clone())?;
    let direction = current
        .direction_actor(&bob.actor)
        .context("actual native holder direction absent")?;
    ensure!(
        !direction.scope_instances.is_empty() && !direction.scope_grants.is_empty(),
        "native Contact CurrentRefresh requires actual nonempty granted scope originals"
    );
    let mut refs = direction
        .scope_instances
        .iter()
        .map(|instance| instance.grant_event_ref.clone())
        .collect::<Vec<_>>();
    refs.sort();
    refs.dedup();
    let idempotency_key =
        arkret_wire::IdempotencyKey::new(arkret_identifiers::new_prefixed_uuid7("ak:idempotency:"))
            .map_err(anyhow::Error::msg)?;
    let request = PeerContactSubmitRequestBody::CurrentRefresh {
        requester: ContactPeer::Human {
            account_id: alice.account.clone(),
        },
        trust_domain_id: target.trust_domain().clone(),
        initial_contact_round_digest: Some(
            current
                .initial_identity
                .as_ref()
                .context("actual accepted first Contact identity absent")?
                .round
                .contact_round_digest
                .clone(),
        ),
        known_revision: direction.head_operation.revision(),
        grant_event_ids: refs,
        contact_address: PeerContactAddress::for_recipient(
            ContactPeer::Human {
                account_id: bob.account.clone(),
            },
            arkret_models_identity::ServiceResolutionCarrier::ResolutionUrl {
                resolution_url: target.url(
                    &arkret_models_identity::canonical_service_resolution_path(target.service_id()),
                ),
            },
        ),
    };
    let response = send(
        target,
        source,
        &request,
        &idempotency_key,
        reqwest::StatusCode::OK,
    )
    .await?;
    let after = original(target, alice, bob).await?;
    let control = control_original(target, alice, &request, &idempotency_key).await?;
    ensure!(
        control["response_body"] == response
            && control["request_hash"] == arkret_canonical::canonical_sha256(&request)?,
        "native Contact control has no exact durable result"
    );
    let replay = send(
        target,
        source,
        &request,
        &idempotency_key,
        reqwest::StatusCode::OK,
    )
    .await?;
    ensure!(
        response == replay,
        "peer Contact exact replay changed its frozen native original"
    );
    let after_replay = original(target, alice, bob).await?;
    let control_replay = control_original(target, alice, &request, &idempotency_key).await?;
    ensure!(
        after == after_replay && control == control_replay,
        "native Contact retry changed its stored source or frozen control original"
    );
    let mut changed = request.clone();
    let PeerContactSubmitRequestBody::CurrentRefresh { known_revision, .. } = &mut changed else {
        anyhow::bail!("native Contact test did not build CurrentRefresh");
    };
    *known_revision = known_revision
        .checked_add(1)
        .context("Contact revision overflow")?;
    let refusal = send(
        target,
        source,
        &changed,
        &idempotency_key,
        reqwest::StatusCode::CONFLICT,
    )
    .await?;
    let refusal: arkret_wire::Problem = serde_json::from_value(refusal)?;
    ensure!(refusal.code() == "duplicate_conflict" && refusal.status == 409);
    ensure!(
        original(target, alice, bob).await? == after
            && control_original(target, alice, &request, &idempotency_key).await? == control,
        "reusing the same Idempotency-Key with changed signed bytes modified the original"
    );
    let source_original = original(source, alice, bob).await?;
    let actual: ContactPrivateState = serde_json::from_value(after["current_state"].clone())?;
    ensure!(
        actual.initial_identity == current.initial_identity
            && actual.round_events == current.round_events
            && actual
                .direction_actor(&bob.actor)
                .context("native holder direction disappeared")?
                .head_operation
                == direction.head_operation,
        "native CurrentRefresh changed its accepted round or holder operation"
    );
    Ok(
        json!({"locator":locator,"request_event":request_event,"acceptance_receipt_digest":receipt_digest,"wire_key":idempotency_key,"conflict_status":refusal.status,"conflict_code":refusal.code(),"incoming":incoming,"accepted_source":accepted_alice,"accepted_target":accepted_bob,"before":before,"after":after,"after_replay":after_replay,"control":control,"control_replay":control_replay,"source_original":source_original,"request":request,"response":response,"replay":replay,"source_actor":alice.actor,"target_actor":bob.actor}),
    )
}

struct NativeContactHistory(Vec<arkret_models_identity::IdentityLogListResponseBody>);
impl arkret_identity::AuthorityDidHistoryResolver for NativeContactHistory {
    fn resolve_complete_history(
        &self,
        did: &arkret_wire::Did,
    ) -> std::result::Result<
        arkret_models_identity::IdentityLogListResponseBody,
        arkret_identity::AuthorityHistoryUnavailable,
    > {
        self.0
            .iter()
            .find(|history| &history.did == did)
            .cloned()
            .ok_or_else(|| arkret_identity::AuthorityHistoryUnavailable {
                message: "DID is outside independently admitted native Station histories".into(),
            })
    }
}

pub(super) fn verify(observations: &NativeOperationObservations, artifact: &Value) -> Result<()> {
    let request: PeerContactSubmitRequestBody =
        serde_json::from_value(artifact["request"].clone())?;
    let response: PeerContactSubmitResponseBody =
        serde_json::from_value(artifact["response"].clone())?;
    let histories = observations.accepted_identity_material.iter().map(|material|serde_json::from_value(material["account_authority_history"].clone())).collect::<std::result::Result<Vec<arkret_models_identity::IdentityLogListResponseBody>,_>>()?;
    for history in &histories {
        let service = arkret_identifiers::project_did_to_core_id(&history.did)?;
        let _ =
            native_station_resolution(observations, &service, arkret_canonical::Timestamp::now())?;
    }
    arkret::contact_authorization::verify_contact_current_refresh_response(
        &request,
        &response,
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::Timestamp::now(),
        &NativeContactHistory(histories),
    )?;
    let PeerContactSubmitResponseBody::Control(
        PeerContactControlSubmitResponseBody::CurrentRefresh {
            status,
            control_receipt,
            material,
            ..
        },
    ) = &response
    else {
        anyhow::bail!("native Contact response has no full actual authority material")
    };
    ensure!(
        serde_json::to_value(status)? == serde_json::to_value(&control_receipt.outcome)?
            && control_receipt.control_material_digest.is_some(),
        "peer Contact CurrentRefresh receipt outcome or control_material_digest drifted"
    );
    ensure!(
        !material.current_proof.scope_instances.is_empty(),
        "native Contact response omitted its nonempty granted scope"
    );
    verify_current_refresh_receipt_status_matrix(&artifact["response"])?;
    let exchanges = observations
        .exchanges
        .iter()
        .filter(|row| row.operation_id.as_str() == OP)
        .collect::<Vec<_>>();
    ensure!(
        exchanges.len() >= 2,
        "native Contact current recovery and exact replay exchanges absent"
    );
    for exchange in exchanges {
        verify_native_station_http_request(
            observations,
            exchange,
            &[arkret_signatures::http_signature::Component::Header(
                "idempotency-key".into(),
            )],
        )?;
        ensure!(
            exchange.response_status == 200
                && exchange
                    .explicit_request_headers
                    .get("idempotency-key")
                    .map(String::as_str)
                    == artifact["wire_key"].as_str()
                && exchange.request_body.get("idempotency_key").is_none(),
            "peer Contact retry changed the authenticated key",
        );
        ensure!(
            exchange.explicit_request_headers["source-service-id"]
                != exchange.explicit_request_headers["destination-service-id"],
            "native peer Contact reused one Station"
        );
        ensure!(
            exchange.request_body == artifact["request"]
                && exchange.response_body == artifact["response"],
            "peer Contact proof differs from actual observed bytes"
        );
    }
    Ok(())
}

fn verify_current_refresh_receipt_status_matrix(valid_response: &Value) -> Result<()> {
    const RESPONSE_SCHEMA: &str =
        "schemas/contact-operations.schema.json#/$defs/peer_contact_submit_response_body";
    let check_valid = |candidate: &Value| -> bool {
        cotest_test_support::wire::validate_spec_json_value(RESPONSE_SCHEMA, candidate).is_ok()
            && serde_json::from_value::<PeerContactSubmitResponseBody>(candidate.clone()).is_ok()
    };

    for outer_status in ["accepted", "duplicate"] {
        for receipt_outcome in ["accepted", "duplicate", "deferred"] {
            let mut candidate = valid_response.clone();
            candidate["status"] = json!(outer_status);
            candidate["control_receipt"]["outcome"] = json!(receipt_outcome);
            let should_pass = outer_status == receipt_outcome;
            ensure!(
                check_valid(&candidate) == should_pass,
                "current_refresh (status={outer_status}, outcome={receipt_outcome}) validation mismatch"
            );
            if should_pass {
                let mut missing_digest = candidate.clone();
                missing_digest["control_receipt"]
                    .as_object_mut()
                    .context("control_receipt object")?
                    .remove("control_material_digest");
                ensure!(
                    !check_valid(&missing_digest),
                    "current_refresh ({outer_status}) without control_material_digest must fail validation"
                );
            }
        }
    }

    let mut deferred_receipt = valid_response["control_receipt"].clone();
    deferred_receipt["outcome"] = json!("deferred");
    deferred_receipt
        .as_object_mut()
        .context("deferred control_receipt object")?
        .remove("control_material_digest");
    let deferred = json!({
        "operation_kind": "control_deferred",
        "status": "deferred",
        "request_kind": "current_refresh",
        "control_receipt": deferred_receipt,
        "retry_after_ms": 1000,
    });
    ensure!(
        check_valid(&deferred),
        "valid control_deferred response was rejected"
    );

    let mut deferred_with_digest = deferred.clone();
    deferred_with_digest["control_receipt"]["control_material_digest"] =
        valid_response["control_receipt"]["control_material_digest"].clone();
    ensure!(
        !check_valid(&deferred_with_digest),
        "control_deferred with control_material_digest must fail validation"
    );

    let mut deferred_with_material = deferred;
    deferred_with_material["material"] = valid_response["material"].clone();
    ensure!(
        !check_valid(&deferred_with_material),
        "control_deferred with material must fail validation"
    );
    Ok(())
}

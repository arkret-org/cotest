//! Native MIMI content carries an actual encrypted MLS application envelope.
use arkret_models_collaboration::mimi_operations::{
    MimiSubmitMessageRequestBody, MimiSubmitMessageResponseBody,
};

use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::mls_lifecycle_live::{self as mls, Member};

#[allow(clippy::too_many_arguments)]
pub(super) async fn exercise(
    station: &ArkretServer,
    alice: &Member,
    bob: &Member,
    sender: &mut arkret::ArkretMlsGroup,
    recipient: &mut arkret::ArkretMlsGroup,
    realm: &arkret_wire::RealmId,
    state_ref: &arkret_wire::EventId,
    binding: &arkret_wire::CommittedEventFullView,
) -> Result<Value> {
    let room = binding
        .event
        .payload
        .get("mimi_room_uri")
        .and_then(Value::as_str)
        .context("actual accepted MIMI room")?;
    let strand = alice.client.default_strand_id(realm.as_str())?;
    let directory = crate::harness::expect_json(
        station
            .http()
            .get(station.url("/_arkret/open/mimi/provider-directory")),
        reqwest::StatusCode::OK,
    )
    .await?;
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let plaintext = arkret_canonical::canonical_json_bytes(&arkret::ContentBlock::text(
        "Native MIMI MLS encrypted content",
    ))?;
    let original = alice.client.author_event(realm.as_str(),arkret::EventKind::MessageCreate.as_str(),
        json!({"strand_id":strand,"track_name":"discussion","content":arkret::ContentBlock::text("Native MIMI MLS encrypted content")}),
    ).await?;
    let (original, sealed) =
        crate::harness::content::seal_device_message(&alice.client, sender, state_ref, original)
            .await?;
    let envelope = sealed.to_envelope()?;
    let ciphertext = arkret_canonical::canonical_json_bytes(&envelope)?;
    ensure!(
        !ciphertext
            .windows(plaintext.len())
            .any(|window| window == plaintext),
        "MIMI container leaked the clear content"
    );
    let state = mls::accepted_full_view(&alice.client, state_ref).await?;
    let governance = state
        .event
        .payload
        .get("governance_binding")
        .context("actual accepted MLS governance binding")?;
    let descriptor =
        arkret_canonical::canonical_json_bytes(&json!({"governance_binding":governance}))?;
    let request: MimiSubmitMessageRequestBody = serde_json::from_value(
        json!({"sender_actor_id":alice.actor,"sender_endpoint":{"kind":"device","device_id":alice.device},"event_submission":{"event":original},"ciphertext":{"content_type":"application/vnd.arkret.content+json","ciphertext_digest":arkret_canonical::sha256_digest(&ciphertext),"payload":arkret_canonical::base64url_encode(&ciphertext)},"mls_group_id":scope.canonical_mls_group_id()?,"epoch":sender.epoch().to_string(),"associated_data":{"content_type":"application/json","payload_digest":arkret_canonical::sha256_digest(&descriptor),"payload":arkret_canonical::base64url_encode(&descriptor)}}),
    )?;
    let path = format!("/_arkret/open/mimi/strands/{strand}/messages");
    let mut refusals = Vec::new();
    for field in [
        "sender",
        "endpoint",
        "authorization",
        "created_at",
        "room",
        "ciphertext",
    ] {
        let mut changed = json!(request);
        let mut target_room = room.to_owned();
        match field {
            "sender" => changed["sender_actor_id"] = json!(bob.actor),
            "endpoint" => changed["sender_endpoint"]["device_id"] = json!(bob.device),
            "authorization" => {
                changed["event_submission"]["event"]["authorization_ref"] =
                    json!(arkret_wire::GrantId::from_event_id(&binding.event.event_id))
            }
            "created_at" => {
                changed["event_submission"]["event"]["created_at"] =
                    json!(arkret_canonical::format_timestamp_canonical(
                        original.created_at - chrono::Duration::seconds(1)
                    ))
            }
            "room" => target_room.push_str("-substituted"),
            "ciphertext" => {
                changed["ciphertext"]["payload"] =
                    json!(arkret_canonical::base64url_encode(b"changed"));
                changed["ciphertext"]["ciphertext_digest"] =
                    json!(arkret_canonical::sha256_digest(b"changed"));
            }
            _ => unreachable!(),
        }
        let (status, problem) = crate::scenarios::mimi_facade_live::signed_post_inner(
            station,
            &path,
            Some(&target_room),
            station.service_id().as_str(),
            &changed,
            None,
        )
        .await?;
        ensure!(
            status.is_client_error(),
            "MIMI accepted changed {field}: {status} {problem}"
        );
        refusals.push(json!({"field":field,"http_status":status.as_u16(),"problem":problem}));
    }
    let refused_effects = mapping_effects(station, &original.event_id).await?;
    ensure!(
        refused_effects == [0, 0, 0],
        "MIMI refusals wrote {refused_effects:?}"
    );
    let (status, response) = crate::scenarios::mimi_facade_live::signed_post_inner(
        station,
        &format!("/_arkret/open/mimi/strands/{strand}/messages"),
        Some(room),
        station.service_id().as_str(),
        &json!(request),
        None,
    )
    .await?;
    ensure!(
        status == reqwest::StatusCode::OK,
        "actual encrypted MIMI message refused: {status} {response}"
    );
    let typed: MimiSubmitMessageResponseBody = serde_json::from_value(response.clone())?;
    let event_id = typed
        .event_ref
        .context("actual inbound MIMI mapping omitted its accepted Event")?;
    let committed = mls::accepted_full_view(&bob.client, &event_id).await?;
    ensure!(
        committed.event == original && committed.event.actual_signer() == &alice.actor,
        "MIMI admission replaced the original signed Event"
    );
    let received: arkret_models_collaboration::events_payloads::message::MessageCreatePayload =
        serde_json::from_value(json!(committed.event.payload))?;
    let encrypted = received
        .encrypted_content
        .context("MIMI discarded the actual encrypted envelope")?;
    ensure!(
        json!(encrypted) == json!(envelope) && !committed.event.payload.contains_key("content"),
        "mapping exposed plaintext or rewrote the cryptographic envelope"
    );
    ensure!(
        arkret_models_crypto::EventContentMaterial::outer_event_for(&original)?
            == arkret_models_crypto::EventContentMaterial::outer_event_for(&committed.event)?,
        "MIMI mapping substituted the outer Event authenticated by the content ciphertext"
    );
    let sender_domain = String::from_utf8(arkret_models_crypto::mls_basic_credential_identity(
        &alice.actor,
    )?)?;
    let header = encrypted.reconstruct_pre_encryption_header(
        arkret::EncryptedPayloadScheme::EpochContentAead,
        scope,
        arkret_wire::EventKind::MessageCreate.as_str(),
        sender_domain,
        None,
        crate::harness::content::original_material(
            &bob.client,
            recipient,
            &committed.event,
            &encrypted,
        )
        .await?,
    )?;
    let payload = arkret::encrypted_envelope_to_payload_with_verified_header(&encrypted, header)?;
    let opened = arkret::MessageCrypto::decrypt(
        recipient,
        &arkret::EncryptedMessage {
            message_id: event_id.to_string(),
            payload,
        },
    )?;
    ensure!(
        opened == plaintext,
        "actual MIMI recipient could not authenticate and decrypt the admitted ciphertext"
    );
    let (retry_status, retry_response) = crate::scenarios::mimi_facade_live::signed_post_inner(
        station,
        &format!("/_arkret/open/mimi/strands/{strand}/messages"),
        Some(room),
        station.service_id().as_str(),
        &json!(request),
        None,
    )
    .await?;
    ensure!(
        retry_status.is_success() && retry_response == response,
        "exact MIMI retry changed its result"
    );
    let mut changed_request = json!(request);
    changed_request
        .as_object_mut()
        .context("signed MIMI request")?
        .remove("associated_data")
        .context("fixture requires its valid optional descriptor")?;
    let (changed_status, changed_problem) = crate::scenarios::mimi_facade_live::signed_post_inner(
        station,
        &path,
        Some(room),
        station.service_id().as_str(),
        &changed_request,
        None,
    )
    .await?;
    ensure!(
        changed_status == reqwest::StatusCode::CONFLICT
            && changed_problem["type"]
                .as_str()
                .is_some_and(|value| value.ends_with("/duplicate_conflict")),
        "MIMI accepted a different request for the same accepted original: {changed_status} {changed_problem}"
    );
    let changed_replay = json!({"request":changed_request,"problem":changed_problem});
    let sender_public_key = arkret_canonical::base64url_encode(
        alice
            .client
            .principal
            .as_ref()
            .context("native sender")?
            .device_signing_key
            .verifying_key()
            .as_bytes(),
    );
    let database = station
        .owned_database_url()
        .context("native mapping receipt database")?
        .to_owned();
    let id = event_id.to_string();
    let (receipt,same_transaction)=tokio::task::spawn_blocking(move || ->Result<(Value,bool)> {
        let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
        let rows=db.query("SELECT a.payload, a.xmin=c.xmin FROM audit_logs a JOIN realm_commits c ON c.commit_json->>'event_ref'=a.payload->>'arkret_event_id' WHERE a.action='mimi.content_mapping' AND a.payload->>'arkret_event_id'=$1",&[&id])?;
        ensure!(rows.len()==1,"mapping lacked its one durable native receipt");
        Ok((rows[0].get(0),rows[0].get(1)))
    }).await??;
    ensure!(
        same_transaction,
        "mapping receipt and covering RealmCommit have different database transaction IDs"
    );
    Ok(
        json!({"changed_replay":changed_replay,"refusals":refusals,"refused_effects":refused_effects,"same_transaction":same_transaction,"sender_public_key":sender_public_key,"request":request,"response":response,"committed":committed,"mls_state":state,"binding":binding,"mapping_receipt":receipt,"plaintext_base64url":arkret_canonical::base64url_encode(&opened),"directory":directory}),
    )
}

pub(super) fn verify(observations: &NativeOperationObservations, evidence: &Value) -> Result<()> {
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir()
        .context("native mapping receipt schemas")?;
    let (identifier, document) = operation_schema_document(
        &artifacts,
        "schemas/mimi-interop.schema.json#/$defs/content_mapping_receipt",
    )?;
    let mut registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()?
        .context("native mapping receipt registry")?;
    registry.register(
        document["$id"]
            .as_str()
            .context("receipt document id")?
            .to_owned(),
        document,
    );
    registry.validate_value(&identifier, &evidence["mapping_receipt"])?;
    let view: arkret_wire::CommittedEventFullView =
        serde_json::from_value(evidence["committed"].clone())?;
    verify_native_station_commits(observations, std::slice::from_ref(&view))?;
    view.event
        .verify_producer_proof_self_consistency(arkret_canonical::DigestSuite::Sha256)?;
    let proof = view
        .event
        .producer_proof
        .as_ref()
        .context("native participant producer proof")?;
    let original: arkret_wire::Event =
        serde_json::from_value(evidence["request"]["event_submission"]["event"].clone())?;
    ensure!(
        view.event == original,
        "accepted MIMI Event differs from the signed original"
    );
    let sender_key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(
            evidence["sender_public_key"]
                .as_str()
                .context("actual sender Device key")?,
        )?,
    };
    arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
        proof,
        &arkret_signatures::EventProofBuilder::new().envelope_bytes(&view.event)?,
        &view.event.actor_id,
        &sender_key,
        arkret_canonical::DigestSuite::Sha256,
    )?;
    let mut receipt = evidence["mapping_receipt"].clone();
    let receipt_proof: arkret_wire::PayloadProof = serde_json::from_value(
        receipt
            .as_object_mut()
            .context("actual receipt object")?
            .remove("proof")
            .context("actual receipt proof")?,
    )?;
    let source = arkret_identifiers::project_did_to_core_id(
        &arkret_identity::verification_method_did(receipt_proof.verification_method.as_str())?,
    )?;
    let key = native_station_key(
        observations,
        &receipt_proof.verification_method,
        receipt_proof.created_at,
    )?;
    arkret_signatures::verify_ed25519_detached_jws_payload_proof(
        &receipt_proof,
        &arkret_canonical::canonical_json_bytes(&receipt)?,
        &key,
    )?;
    ensure!(
        receipt["arkret_event_id"] == json!(view.event.event_id)
            && receipt["original_envelope_digest"]
                == arkret_canonical::canonical_sha256(&evidence["request"])?,
        "mapping receipt substituted its original or mapped Event"
    );
    let exchange = observations
        .exchanges
        .iter()
        .find(|exchange| {
            exchange.operation_id.as_str() == "ak.open.mimi.command.submit_message.v1"
                && exchange.request_body == evidence["request"]
                && exchange.response_body == evidence["response"]
        })
        .context("actual MIMI acceptance exchange")?;
    let input = verify_native_station_http_request(
        observations,
        exchange,
        &[
            arkret_signatures::http_signature::Component::Header("provider-id".into()),
            arkret_signatures::http_signature::Component::Header("mimi-room-uri".into()),
        ],
    )?;
    ensure!(
        input.expires - input.created <= 300
            && exchange.request_body == evidence["request"]
            && exchange.response_body == evidence["response"]
            && exchange.explicit_request_headers.get("source-service-id")
                == Some(&source.to_string()),
        "MIMI evidence does not bind its actual request and native facade"
    );
    Ok(())
}

pub(super) async fn reject_cross_station_device(
    governor: &ArkretServer,
    home: &ArkretServer,
    owner: &Member,
    remote: &Member,
    realm: &arkret_wire::RealmId,
) -> Result<Value> {
    let directory = crate::harness::expect_json(
        governor
            .http()
            .get(governor.url("/_arkret/open/mimi/provider-directory")),
        reqwest::StatusCode::OK,
    )
    .await?;
    let provider = directory["mimi"]["provider_id"]
        .as_str()
        .context("governor MIMI provider")?;
    let strand = owner.client.default_strand_id(realm.as_str())?;
    let room = format!("{provider}/rooms/{strand}");
    let binding = owner.client.author_event(realm.as_str(), arkret::EventKind::MimiRoomBinding.as_str(),
        json!({"profile":"ak.profile.mimi_interop.v1","mimi_room_uri":room,
            "binding_scope":{"realm_id":realm,"strand_id":strand},"hub_provider_id":governor.service_id(),
            "local_provider_role":"hub","status":"accepted"})).await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &owner.client,
        &owner.account,
        owner.device.as_str(),
        &binding,
    )
    .await?;
    let event = remote.client.author_event(realm.as_str(),arkret::EventKind::MessageCreate.as_str(),
        json!({"strand_id":strand,"track_name":"discussion","content":arkret::ContentBlock::text("remote native original")})).await?;
    let db = governor
        .owned_database_url()
        .context("governor database")?
        .to_owned();
    let device = remote.device.to_string();
    let origin = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut conn = postgres::Client::connect(&db,postgres::NoTls)?;
        Ok(conn.query_one("SELECT evidence_json FROM forwarded_producer_device_evidence WHERE device_id=$1 ORDER BY attested_at DESC LIMIT 1",&[&device])?.get(0))
    }).await??;
    let mut body = json!({"sender_actor_id":remote.actor,"sender_endpoint":{"kind":"device","device_id":remote.device},
        "event_submission":{"event":event}});
    let path = format!("/_arkret/open/mimi/strands/{strand}/messages");
    let mut attempts = Vec::new();
    for include_peer_evidence in [false, true] {
        if include_peer_evidence {
            body["producer_device_evidence"] = origin.clone();
        }
        let (status, problem) = crate::scenarios::mimi_facade_live::signed_post_from(
            governor,
            home,
            &path,
            Some(&room),
            home.service_id().as_str(),
            &body,
            None,
            None,
        )
        .await?;
        let kind = if include_peer_evidence {
            "dependency_missing"
        } else {
            "schema_violation"
        };
        ensure!(
            problem["type"]
                .as_str()
                .is_some_and(|value| value.ends_with(kind)),
            "cross-Station MIMI admission returned {status} {problem}"
        );
        attempts.push(json!({"request":body,"response":problem}));
    }
    let effects = mapping_effects(governor, &event.event_id).await?;
    ensure!(
        effects == [0, 0, 0],
        "remote MIMI rejection wrote {effects:?}"
    );
    Ok(
        json!({"source":home.service_id(),"destination":governor.service_id(),"event":event,"attempts":attempts,"effects":effects}),
    )
}

async fn mapping_effects(station: &ArkretServer, event: &arkret_wire::EventId) -> Result<Vec<i64>> {
    let db = station
        .owned_database_url()
        .context("station database")?
        .to_owned();
    let id = event.to_string();
    tokio::task::spawn_blocking(move || -> Result<Vec<i64>> {
        let mut conn = postgres::Client::connect(&db,postgres::NoTls)?;
        let row = conn.query_one("SELECT (SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=$1),(SELECT count(*) FROM realm_commits WHERE commit_json->>'event_ref'=$1),(SELECT count(*) FROM audit_logs WHERE action='mimi.content_mapping' AND payload->>'arkret_event_id'=$1)", &[&id])?;
        Ok(vec![row.get(0),row.get(1),row.get(2)])
    }).await?
}

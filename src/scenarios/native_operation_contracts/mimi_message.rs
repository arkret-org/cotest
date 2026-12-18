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
    let path = format!("/_arkret/peer/mimi/strands/{strand}/messages");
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
                        original.created_at - jiff::SignedDuration::from_secs(1)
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
        &format!("/_arkret/peer/mimi/strands/{strand}/messages"),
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
        &format!("/_arkret/peer/mimi/strands/{strand}/messages"),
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
        let rows=db.query("SELECT a.payload, a.xmin=c.xmin FROM audit_logs a JOIN stream_commits c ON c.commit_json->>'event_ref'=a.payload->>'arkret_event_id' WHERE a.action='mimi.content_mapping' AND a.payload->>'arkret_event_id'=$1",&[&id])?;
        ensure!(rows.len()==1,"mapping lacked its one durable native receipt");
        Ok((rows[0].get(0),rows[0].get(1)))
    }).await??;
    ensure!(
        same_transaction,
        "mapping receipt and covering StreamCommit have different database transaction IDs"
    );
    Ok(
        json!({"changed_replay":changed_replay,"refusals":refusals,"refused_effects":refused_effects,"same_transaction":same_transaction,"sender_public_key":sender_public_key,"request":request,"response":response,"committed":committed,"mls_state":state,"binding":binding,"mapping_receipt":receipt,"plaintext_base64url":arkret_canonical::base64url_encode(&opened),"directory":directory}),
    )
}

pub(super) fn verify(observations: &NativeOperationObservations, evidence: &Value) -> Result<()> {
    use arkret_models_collaboration::mimi_operations::MimiContentMappingReceipt;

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
    let receipt: MimiContentMappingReceipt =
        serde_json::from_value(evidence["mapping_receipt"].clone())?;
    let receipt_proof = &receipt.proof;
    let source = arkret_identifiers::project_did_to_core_id(
        &arkret_identity::verification_method_did(receipt_proof.verification_method.as_str())?,
    )?;
    let key = native_station_key(
        observations,
        &receipt_proof.verification_method,
        receipt_proof.created_at,
    )?;
    arkret_signatures::verify_ed25519_detached_jws_payload_proof(
        receipt_proof,
        &receipt.signature_bytes()?,
        &key,
    )?;
    ensure!(
        receipt.arkret_event_id == view.event.event_id
            && receipt.original_envelope_digest.as_str()
                == arkret_canonical::canonical_sha256(&evidence["request"])?
            && evidence["response"]["content_mapping_receipt"] == evidence["mapping_receipt"],
        "mapping receipt substituted its original or mapped Event"
    );
    let exchange = observations
        .exchanges
        .iter()
        .find(|exchange| {
            exchange.operation_id.as_str() == "ak.peer.mimi.message.command.submit.v1"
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

pub(in crate::scenarios) async fn exercise_cross_station_device(
    governor: &ArkretServer,
    home: &ArkretServer,
    owner: &Member,
    remote: &Member,
    realm: &arkret_wire::RealmId,
    encryption: Option<(
        &mut arkret::ArkretMlsGroup,
        &arkret_wire::CommittedEventFullView,
    )>,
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
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let mut binding_payload = json!({"profile":"ak.profile.mimi_interop.v1","mimi_room_uri":room,
        "binding_scope":{"realm_id":realm,"strand_id":strand},"hub_provider_id":governor.service_id(),
        "local_provider_role":"hub","status":"accepted"});
    if encryption.is_some() {
        binding_payload["mls_group_id"] = json!(scope.canonical_mls_group_id()?);
    }
    let binding = owner
        .client
        .author_event(
            realm.as_str(),
            arkret::EventKind::MimiRoomBinding.as_str(),
            binding_payload,
        )
        .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &owner.client,
        &owner.account,
        owner.device.as_str(),
        &binding,
    )
    .await?;
    crate::scenarios::human_device_producer_live::grant_message_create(
        &owner.client,
        governor,
        realm.as_str(),
        &remote.account,
    )
    .await?;
    let event = remote.client.author_event(realm.as_str(),arkret::EventKind::MessageCreate.as_str(),
        json!({"strand_id":strand,"track_name":"discussion","content":arkret::ContentBlock::text("remote native original")})).await?;
    let (event, slots, backup_producer) = if let Some((group, state)) = encryption {
        let (event, sealed) = crate::harness::content::seal_device_message(
            &remote.client,
            group,
            &state.event.event_id,
            event,
        )
        .await?;
        let ciphertext = arkret_canonical::canonical_json_bytes(&sealed.to_envelope()?)?;
        let governance = state
            .event
            .payload
            .get("governance_binding")
            .context("accepted remote MLS governance binding")?;
        let descriptor =
            arkret_canonical::canonical_json_bytes(&json!({"governance_binding":governance}))?;
        (
            event,
            Some(json!({
                "ciphertext":{"content_type":"application/vnd.arkret.content+json","ciphertext_digest":arkret_canonical::sha256_digest(&ciphertext),"payload":arkret_canonical::base64url_encode(&ciphertext)},
                "mls_group_id":scope.canonical_mls_group_id()?,
                "epoch":group.epoch().to_string(),
                "associated_data":{"content_type":"application/json","payload_digest":arkret_canonical::sha256_digest(&descriptor),"payload":arkret_canonical::base64url_encode(&descriptor)}
            })),
            Some(group.local_content_endpoint()?),
        )
    } else {
        (event, None, None)
    };
    let db = governor
        .owned_database_url()
        .context("governor database")?
        .to_owned();
    let device = remote.device.to_string();
    let (template, resolutions, bundle) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut conn = postgres::Client::connect(&db,postgres::NoTls)?;
        let origin:Value=conn.query_one("SELECT evidence_json FROM forwarded_producer_device_evidence WHERE device_id=$1 ORDER BY attested_at DESC LIMIT 1",&[&device])?.get(0);
        let archive:coland_storage::ForwardEvidenceArchive=serde_json::from_value(origin)?;
        let id=archive.evidence.device_projection_attestation.attestation.endpoint_auth_bundle_id.as_ref().context("missing retained remote endpoint bundle ID")?;
        let entry:Value=conn.query_one("SELECT original FROM endpoint_remote_bundles WHERE bundle_id=$1",&[&id.as_str()])?.get(0);
        ensure!(entry["endpoint_auth_bundle_id"]==json!(id),"remote endpoint bundle changed");
        Ok((archive.evidence,archive.service_resolutions,entry))
    }).await??;
    let mut body = json!({"sender_actor_id":remote.actor,"sender_endpoint":{"kind":"device","device_id":remote.device},
        "event_submission":{"event":event}});
    if let Some(Value::Object(slots)) = slots {
        body.as_object_mut()
            .context("remote Device MIMI body")?
            .extend(slots);
    }
    let path = format!("/_arkret/peer/mimi/strands/{strand}/messages");
    body["service_resolutions"] = serde_json::to_value(&resolutions)?;
    body["endpoint_auth_bundles"] = json!([bundle]);
    let method = template
        .device_projection_attestation
        .proof
        .verification_method
        .clone();
    let signing_key = home.federation_signing_key()?;
    let wrong_digest = if let Some(producer) = backup_producer {
        use arkret_event_draft::EventContentEnvelopesExt as _;
        use arkret_models_crypto::{ContentBackupSourceDraft, KeyOperationSignature};
        use arkret_models_kernel::content_history::ContentBackupSource;
        use arkret_wire::{Base64UrlString, NonEmptyString};
        use ed25519_dalek::Signer as _;

        // The fixture acts as the submitting provider. The originating Device
        // already used its real Station to accept the referenced root backups.
        let attested_at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let proof = event
            .producer_proof
            .as_ref()
            .context("missing original producer proof")?;
        let draft = ContentBackupSourceDraft {
            event_ref: event.event_id.clone(),
            producer_verification_method: proof.verification_method.clone(),
            producer_signature: proof
                .signature
                .clone()
                .context("missing original producer signature")?,
            producer,
            effective_scope: event.scope_ref.clone(),
            destination_service_id: governor.service_id().clone(),
            protections_digest: event.event_content_protections_digest()?,
            verification_method: method.clone(),
            attested_at,
            expires_at: attested_at + jiff::SignedDuration::from_mins(5),
        };
        let signature = KeyOperationSignature {
            kid: NonEmptyString::new(method.as_str()).map_err(anyhow::Error::msg)?,
            signature_algorithm: Some(NonEmptyString::new("Ed25519").map_err(anyhow::Error::msg)?),
            signature: Base64UrlString::new(arkret_canonical::base64url_encode(
                signing_key.sign(&draft.signing_payload_bytes()?).to_bytes(),
            ))
            .map_err(anyhow::Error::msg)?,
        };
        let source = ContentBackupSource {
            attestation: draft.into_attestation(signature)?,
            service_resolution_index: template.service_resolution_index,
        };
        arkret::verify_content_backup_source_signature(&source, &resolutions)?;
        let omission =
            arkret_models_collaboration::mimi_operations::mimi_forward_body_digest(&body)?;
        body["content_backup_source"] = serde_json::to_value(source)?;
        omission
    } else {
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"another request"))?
    };
    let sign = |digest| -> Result<Value> {
        let mut evidence = template.clone();
        let mut core = evidence.device_projection_attestation.attestation;
        ensure!(core.account_id == remote.account && core.device_id == remote.device);
        core.event_authorization.event_id = event.event_id.clone();
        core.event_authorization.destination_service_id = governor.service_id().clone();
        core.event_authorization.verification_method = event
            .producer_proof
            .as_ref()
            .context("remote Device producer proof")?
            .verification_method
            .clone();
        core.event_authorization.forward_body_digest = digest;
        core.attested_at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        core.expires_at = core.attested_at + jiff::SignedDuration::from_mins(5);
        evidence.device_projection_attestation =
            arkret_signatures::device_projection::sign_forward_device_projection_attestation(
                core,
                method.clone(),
                &signing_key,
            )?;
        let mut request = body.clone();
        request["producer_device_evidence"] = serde_json::to_value(evidence)?;
        Ok(request)
    };
    let send = async |request: &Value| {
        crate::scenarios::mimi_facade_live::signed_post_from(
            governor,
            home,
            &path,
            Some(&room),
            home.service_id().as_str(),
            request,
            None,
            None,
        )
        .await
    };
    let mut attempts = Vec::new();
    for (request, code) in [
        (body.clone(), arkret_wire::ErrorCode::SchemaViolation),
        (
            sign(wrong_digest)?,
            arkret_wire::ErrorCode::SignatureInvalid,
        ),
    ] {
        let (status, problem) = send(&request).await?;
        ensure!(
            status.as_u16() == code.http_status()
                && problem["type"]
                    .as_str()
                    .is_some_and(|value| value.ends_with(code.as_str())),
            "cross-Station MIMI admission returned {status} {problem}"
        );
        attempts.push(json!({"request":request,"response":problem}));
    }
    let effects = mapping_effects(governor, &event.event_id).await?;
    ensure!(
        effects == [0, 0, 0],
        "remote MIMI rejection wrote {effects:?}"
    );
    let request =
        sign(arkret_models_collaboration::mimi_operations::mimi_forward_body_digest(&body)?)?;
    let (status, response) = send(&request).await?;
    ensure!(
        status.is_success(),
        "remote MIMI Device original refused: {status} {response}"
    );
    let (replay_status, replay) = send(&request).await?;
    ensure!(
        replay_status.is_success() && replay == response,
        "remote MIMI replay changed the result"
    );
    let receipt: arkret_models_collaboration::mimi_operations::MimiContentMappingReceipt =
        serde_json::from_value(response["content_mapping_receipt"].clone())?;
    let receipt_source = arkret_identifiers::project_did_to_core_id(
        &arkret_identity::verification_method_did(receipt.proof.verification_method.as_str())?,
    )?;
    ensure!(
        receipt_source == *governor.service_id()
            && receipt.arkret_event_id == event.event_id
            && receipt.original_envelope_digest.as_str()
                == arkret_canonical::canonical_sha256(&request)?
    );
    arkret_signatures::verify_ed25519_detached_jws_payload_proof(
        &receipt.proof,
        &receipt.signature_bytes()?,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: governor
                .federation_signing_key()?
                .verifying_key()
                .to_bytes()
                .to_vec(),
        },
    )?;
    ensure!(mapping_effects(governor, &event.event_id).await? == [1, 1, 1]);
    Ok(
        json!({"source":home.service_id(),"destination":governor.service_id(),"event":event,
        "attempts":attempts,"effects":effects,"request":request,"response":response}),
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
        let row = conn.query_one("SELECT (SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=$1),(SELECT count(*) FROM stream_commits WHERE commit_json->>'event_ref'=$1),(SELECT count(*) FROM audit_logs WHERE action='mimi.content_mapping' AND payload->>'arkret_event_id'=$1)", &[&id])?;
        Ok(vec![row.get(0),row.get(1),row.get(2)])
    }).await?
}

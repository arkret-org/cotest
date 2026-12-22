//! Exercise the exact peer body frozen before the first H_other -> G_0 send.
use arkret_canonical::{canonical_json_bytes, canonical_sha256};
use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitResponseBody;

use super::*;
use crate::harness::ArkretServer;
const FORWARD: &str = "direct_conversation_founding_forward";
const EVIDENCE: &str = "producer_device_evidence";
const AUTH: &str = "founding_unit_device_authorization";

async fn read_intent(source_url: &str, destination: &str, key: &str) -> Result<Vec<u8>> {
    let args = (
        source_url.to_owned(),
        destination.to_owned(),
        key.to_owned(),
    );
    tokio::task::spawn_blocking(move||->Result<Vec<u8>>{
        let (url,destination,key)=args;
        let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
        Ok(db.query_one("SELECT canonical_request FROM direct_forward_intents WHERE destination=$1 AND idempotency_key::text=$2",&[&destination,&key])?.get(0))
    }).await?
}

async fn footprint(url: &str, realm: &RealmId) -> Result<Value> {
    let url = url.to_owned();
    let realm = realm.to_string();
    tokio::task::spawn_blocking(move||->Result<Value>{
        let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
        Ok(db.query_one("SELECT jsonb_build_object(
           'admissions',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.idempotency_key) FROM direct_forward_admissions a),
           'commits',(SELECT jsonb_agg(commit_json::jsonb ORDER BY stream_position) FROM stream_commits WHERE realm_id=$1),
           'facts',(SELECT jsonb_agg(k.producer_source_fact ORDER BY c.stream_position)
                     FROM stream_commits c JOIN producer_signer_keys k USING (commit_id) WHERE c.realm_id=$1),
           'slot',(SELECT to_jsonb(s) FROM direct_conversation_founding_slots s WHERE s.realm_id=$1),
           'events',(SELECT count(*) FROM canonical_events WHERE realm_id=$1))",&[&realm])?.get(0))
    }).await?
}

fn device_mutations(
    original: &Value,
    station: &arkret_wire::DidCoreId,
) -> Result<Vec<(&'static str, Value)>> {
    let mut cases = Vec::new();
    let mut missing = original.clone();
    missing
        .as_object_mut()
        .context("peer request")?
        .remove("service_resolutions");
    cases.push(("device_missing_dictionary", missing));
    let mut mismatch = original.clone();
    mismatch[FORWARD][EVIDENCE]["service_resolution_index"] = json!(1);
    cases.push(("device_resolution_index_mismatch", mismatch));
    let mut extra = original.clone();
    extra["service_resolutions"]
        .as_array_mut()
        .context("origin dictionary")?
        .push(original["service_resolutions"][0].clone());
    cases.push(("device_extra_resolution", extra));
    let mut legacy = original.clone();
    legacy[FORWARD]
        .as_object_mut()
        .context("Direct forward")?
        .remove(EVIDENCE);
    legacy[FORWARD]["producer_device_evidences"] =
        json!(vec![original[FORWARD][EVIDENCE].clone(); 4]);
    cases.push(("device_legacy_array", legacy));
    for (name, mut tampered) in [
        ("device_attestation_tampered", original.clone()),
        ("device_third_proof_tampered", original.clone()),
    ] {
        let signature = if name == "device_attestation_tampered" {
            &mut tampered[FORWARD][EVIDENCE]["endpoint_liveness_attestation"]["signature"]
        } else {
            &mut tampered[FORWARD]["unit"]["events"][2]["event"]["producer_proof"]["signature"]
        };
        let raw = signature.as_str().context("founding signature")?;
        let mut bytes = arkret_canonical::base64url_decode(raw)?;
        bytes[0] ^= 1;
        *signature = json!(arkret_canonical::base64url_encode(bytes));
        if name == "device_third_proof_tampered" {
            // Preserve the unit digest binding so the third original must
            // independently fail signature verification.
            let mut stripped = tampered.clone();
            stripped[FORWARD]
                .as_object_mut()
                .context("Direct forward")?
                .remove(EVIDENCE);
            tampered[FORWARD][EVIDENCE][AUTH]["forward_body_digest"] =
                json!(canonical_sha256(&stripped)?);
        }
        cases.push((name, tampered));
    }
    let mut repeated = original.clone();
    repeated[FORWARD][EVIDENCE][AUTH]["event_ids"][2] =
        original[FORWARD][EVIDENCE][AUTH]["event_ids"][0].clone();
    cases.push(("device_first_replayed_for_third", repeated));
    let mut swapped = original.clone();
    swapped[FORWARD][EVIDENCE][AUTH]["event_ids"]
        .as_array_mut()
        .context("event IDs")?
        .swap(0, 1);
    cases.push(("device_ids_swapped", swapped));
    let mut missing = original.clone();
    missing[FORWARD][EVIDENCE][AUTH]["event_ids"]
        .as_array_mut()
        .context("event IDs")?
        .pop();
    cases.push(("device_missing_fourth", missing));
    let mut mixed = original.clone();
    mixed[FORWARD]["unit"]["events"][2]["event"]["producer_proof"]["verification_method"] =
        json!("did:web:other.example#device");
    cases.push(("device_mixed_methods", mixed));
    let mut revision = original.clone();
    let source = &original[FORWARD][EVIDENCE][AUTH]["authorization_ref"];
    let position = source["stream_position"]
        .as_u64()
        .context("founding PCR stream position")?;
    revision[FORWARD][EVIDENCE][AUTH]["revision"]["commit_id"] = source["commit_id"].clone();
    revision[FORWARD][EVIDENCE][AUTH]["revision"]["stream_position"] = json!(position + 1);
    cases.push(("device_mixed_revisions", revision));
    use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
    let foreign = HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
        station_id: station,
        endpoint: &"https://unrelated.example/".parse()?,
        root_seed: [7; 32],
        next_root_seed: [8; 32],
        device_seed: [46; 32],
        device_hpke_private_key: [51; 32],
        device_id: "ak:device:01904100-0000-7000-8000-000000000001".parse()?,
        genesis_salt: GenesisSalt::generate()?,
        created_at: arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        ),
    })?;
    let mut changed = original.clone();
    changed["endpoint_auth_bundles"] = json!([foreign.endpoint_auth_bundle]);
    cases.push(("device_foreign_bundle", changed));
    Ok(cases)
}

pub(crate) async fn verify_forward(
    source: (&ArkretServer, &str),
    target: (&ArkretServer, &str),
    unit: &DirectConversationFoundingUnitSubmission,
    outcome: &DirectConversationFoundingAcceptanceOutcome,
) -> Result<()> {
    let ((author, source_url), (governor, target_url)) = (source, target);
    let realm = unit.events[0].event.require_realm_id()?;
    let key = unit.idempotency_key.as_uuid().to_string();
    let bytes = read_intent(source_url, governor.service_id().as_str(), &key).await?;
    let http: arkret_models_collaboration::authority_commit::PeerAuthoritySubmitHttpBody =
        serde_json::from_slice(&bytes)?;
    ensure!(
        http.clone().into_submission(None).is_err(),
        "Direct peer request lost its required Idempotency-Key"
    );
    let request = http.into_submission(Some(unit.idempotency_key))?;
    request.validate()?;
    let body: Value = serde_json::from_slice(&bytes)?;
    ensure!(
        bytes == canonical_json_bytes(&body)? && body[FORWARD]["unit"] == json!(unit.http_body())
    );
    let before = footprint(target_url, &realm).await?;
    ensure!(
        before["events"] == 4
            && before["commits"] == json!(outcome.commits)
            && !before["slot"].is_null()
    );
    let admissions = before["admissions"]
        .as_array()
        .context("missing forward admission")?;
    let row = admissions
        .iter()
        .find(|r| r["idempotency_key"] == key)
        .context("missing Direct replay identity")?;
    ensure!(
        row["source_station"] == json!(author.service_id())
            && row["realm_id"] == json!(realm)
            && row["request_digest"] == canonical_sha256(&body)?
    );
    let cases = if body[FORWARD].get(EVIDENCE).is_some() {
        let facts: [arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact; 4] =
            serde_json::from_value(before["facts"].clone()).context("four original Device facts")?;
        for (fact, commit) in facts.iter().zip(&outcome.commits) {
            ensure!(
                Some(fact.digest()?) == commit.producer_signer_fact_digest,
                "forwarded Device fact does not match its founding Commit"
            );
        }
        let proof = &body[FORWARD][EVIDENCE];
        let auth = &proof[AUTH];
        ensure!(
            auth["event_ids"]
                .as_array()
                .is_some_and(|ids| ids.len() == 4)
                && body["service_resolutions"]
                    .as_array()
                    .is_some_and(|rows| rows.len() == 1)
        );
        let mut stripped = body.clone();
        stripped[FORWARD]
            .as_object_mut()
            .context("Direct forward")?
            .remove(EVIDENCE);
        let digest = canonical_sha256(&stripped)?;
        for (slot, item) in unit.events.iter().enumerate() {
            ensure!(
                proof["service_resolution_index"] == 0
                    && auth["event_ids"][slot] == json!(item.event.event_id)
                    && auth["verification_method"]
                        == json!(
                            item.event
                                .producer_proof
                                .as_ref()
                                .context("Device proof")?
                                .verification_method
                        )
                    && auth["destination_service_id"] == json!(governor.service_id())
                    && auth["forward_body_digest"] == digest
            );
        }
        let cases = device_mutations(&body, author.service_id())?;
        let changed = cases
            .iter()
            .find(|(name, _)| *name == "device_attestation_tampered")
            .context("changed signature")?;
        let (status, reply) = governor
            .signed_peer_post_with_idempotency_key(
                author,
                "/_arkret/peer/events",
                &canonical_json_bytes(&changed.1)?,
                governor.service_id(),
                Some(&key),
            )
            .await?;
        ensure!(
            status == StatusCode::CONFLICT && problem_type(&reply)? == "duplicate_conflict",
            "changed peer input did not conflict: {status} {}",
            String::from_utf8_lossy(&reply)
        );
        cases
    } else {
        ensure!(
            body[FORWARD]["producer_agent_evidence"].is_object()
                && body.get("service_resolutions").is_none()
        );
        let carrier: arkret_models_identity::AgentProducerEvidence =
            serde_json::from_value(body[FORWARD]["producer_agent_evidence"].clone())?;
        let evidence = &carrier.agent_authority_state_evidence;
        let state = evidence.state.as_ref().context("Agent source state")?;
        let signer = &carrier.authenticated_signer_evidence;
        let head = state.commits.last().context("Agent PCR head")?;
        ensure!(
            head.commit_id != state.authorization.accepted_commit_id
                && head.commit_id == state.source_commit_id
                && signer.authority_commit_id == head.commit_id
                && signer.resolved_at >= head.committed_at
                && signer.resolved_at <= evidence.attestation.issued_at,
            "Agent forwarding must resolve the post-Contact PCR head"
        );
        let mut stale = body.clone();
        stale[FORWARD]["producer_agent_evidence"]["authenticated_signer_evidence"]["authority_commit_id"] =
            json!(state.authorization.accepted_commit_id);
        let mut mixed = body.clone();
        mixed[FORWARD]["unit"]["events"][2]["event"]["producer_proof"]["verification_method"] =
            json!("did:web:other.example#runtime");
        let mut dictionary = body.clone();
        dictionary["service_resolutions"] = json!([]);
        vec![
            ("agent_stale_authorization_cut", stale),
            ("agent_mixed_methods", mixed),
            ("agent_resolution_dictionary", dictionary),
        ]
    };
    for (name, changed) in cases {
        let attempt = fresh_uuid_v7();
        let (status, reply) = governor
            .signed_peer_post_with_idempotency_key(
                author,
                "/_arkret/peer/events",
                &canonical_json_bytes(&changed)?,
                governor.service_id(),
                Some(&attempt),
            )
            .await?;
        ensure!(
            status.is_client_error()
                && !matches!(
                    status,
                    StatusCode::NOT_FOUND
                        | StatusCode::METHOD_NOT_ALLOWED
                        | StatusCode::TOO_MANY_REQUESTS
                ),
            "{name} returned {status}: {}",
            String::from_utf8_lossy(&reply)
        );
        ensure!(
            footprint(target_url, &realm).await? == before,
            "{name} changed the accepted slot"
        );
    }
    // Exercise first admission versus exact replay after the signed
    // attestation actually expires, using fresh HTTP proofs in both cases.
    if let Some(device) = body[FORWARD].get(EVIDENCE) {
        let attestation: arkret_models_crypto::EndpointLivenessAttestation =
            serde_json::from_value(device["endpoint_liveness_attestation"].clone())?;
        let remaining = attestation.expires_at.as_millisecond()
            - arkret_canonical::Timestamp::now().as_millisecond();
        if remaining >= 0 {
            ensure!(remaining <= 31_000, "unexpected Device liveness window");
            tokio::time::sleep(Duration::from_millis(u64::try_from(remaining)? + 10)).await;
        }
        ensure!(arkret_canonical::Timestamp::now() >= attestation.expires_at);
        let attempt = fresh_uuid_v7();
        let (status, reply) = governor
            .signed_peer_post_with_idempotency_key(
                author,
                "/_arkret/peer/events",
                &bytes,
                governor.service_id(),
                Some(&attempt),
            )
            .await?;
        ensure!(
            status.is_client_error()
                && !matches!(
                    status,
                    StatusCode::NOT_FOUND
                        | StatusCode::METHOD_NOT_ALLOWED
                        | StatusCode::TOO_MANY_REQUESTS
                ),
            "expired founding evidence on fresh key returned {status}: {}",
            String::from_utf8_lossy(&reply)
        );
    }
    let (status, reply) = governor
        .signed_peer_post_with_idempotency_key(
            author,
            "/_arkret/peer/events",
            &bytes,
            governor.service_id(),
            Some(&key),
        )
        .await?;
    ensure!(
        status == StatusCode::OK,
        "peer exact retry failed: {status} {}",
        String::from_utf8_lossy(&reply)
    );
    let result: PeerAuthoritySubmitResponseBody = serde_json::from_slice(&reply)?;
    result.validate_for_request(&request)?;
    let mut shape: Value = serde_json::from_slice(&reply)?;
    let replay: DirectConversationFoundingAcceptanceOutcome =
        serde_json::from_value(shape["response_body"].clone())?;
    ensure!(
        replay.status == AggregateAcceptanceStatus::Duplicate
            && replay.commits[3].committed_at == outcome.commits[3].committed_at
            && canonical_json_bytes(&replay.commits)? == canonical_json_bytes(&outcome.commits)?
    );
    shape["response_body"] = json!(AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Duplicate,
        commit: outcome.commits[0].clone()
    });
    let single: PeerAuthoritySubmitResponseBody = serde_json::from_value(shape)?;
    ensure!(
        single.validate_for_request(&request).is_err(),
        "Direct accepted a single-commit reply"
    );
    ensure!(
        footprint(target_url, &realm).await? == before,
        "retry changed founding records"
    );
    ensure!(read_intent(source_url, governor.service_id().as_str(), &key).await? == bytes);
    Ok(())
}

//! Real facade Service identity, provider HTTP signatures and rejection effects.
use anyhow::{Context as _, Result, ensure};
use arkret_wire::EventKind;
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::conformance::CaseExecutionResult;
use crate::harness::{ArkretServer, CanonicalJsonBody as _, TestServerGroup, expect_json};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::live_gate::skip_or_fail;
use crate::scenarios::human_device_producer_live::{
    create_realm_with_join_rule, database, station_env, submit_and_expect_commit,
};
use crate::scenarios::identity_test_support::HARNESS_INTERNAL_AUTHORITY_SECRET;
use crate::scenarios::mls_lifecycle_live::Member;
mod directory;
mod key_material;
mod provider_client;

const GROUP: &str = "mimi-facade-live";
const DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002881";

/// A real remote Agent submits using its current authority and a separate H transport signature.
#[expect(
    clippy::too_many_arguments,
    reason = "Keep the retained producer observation and the original runtime endpoint dictionary explicit"
)]
pub(crate) async fn accepted_remote_agent(
    governor: &ArkretServer,
    home: &ArkretServer,
    owner: &crate::harness::TestActorClient,
    realm: &arkret_wire::RealmId,
    strand: &arkret_wire::StrandId,
    accepted_source: &arkret_wire::StreamCommit,
    endpoint: &arkret_wire::EndpointAuthBundleEntry,
    original: &arkret_wire::Event,
) -> Result<()> {
    let directory = expect_json(
        governor
            .http()
            .get(governor.url("/_arkret/open/mimi/provider-directory")),
        StatusCode::OK,
    )
    .await?;
    let provider = directory["mimi"]["provider_id"]
        .as_str()
        .context("G provider URI")?;
    let room = format!("{provider}/rooms/{strand}");
    let binding = owner.author_event(realm.as_str(),EventKind::MimiRoomBinding.as_str(),
        json!({"profile":"ak.profile.mimi_interop.v1","mimi_room_uri":room,"binding_scope":{"realm_id":realm,"strand_id":strand},
        "hub_provider_id":governor.service_id(),"local_provider_role":"hub","status":"accepted"})).await?;
    let owner_account = binding
        .actor_id
        .as_account_id()
        .context("governor account")?;
    submit_and_expect_commit(owner, owner_account, &owner.device_id, &binding).await?;
    let database = governor
        .owned_database_url()
        .context("G database")?
        .to_owned();
    let earlier = accepted_source.commit_id.to_string();
    let read_db = database.clone();
    let evidence = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&read_db, postgres::NoTls)?;
        Ok(db
            .query_one(
                "SELECT evidence_json FROM forwarded_producer_agent_evidence WHERE commit_id=$1",
                &[&earlier],
            )?
            .get(0))
    })
    .await??;
    let evidence: arkret_models_identity::AgentProducerEvidence = serde_json::from_value(evidence)?;
    ensure!(evidence.endpoint_bundle_ref == endpoint.endpoint_bundle_ref);
    let request = json!({"producer_agent_evidence": evidence,
        "endpoint_auth_bundles":[endpoint], "event_submission":{"event":original}});
    let path = format!("/_arkret/peer/mimi/strands/{strand}/messages");
    let (status, accepted) = signed_post_from(
        governor,
        home,
        &path,
        Some(&room),
        home.service_id().as_str(),
        &request,
        None,
        None,
    )
    .await?;
    ensure!(
        status == StatusCode::OK && accepted["event_id"] == json!(original.event_id),
        "remote Agent original was refused or changed: {status} {accepted}"
    );
    let (status, replay) = signed_post_from(
        governor,
        home,
        &path,
        Some(&room),
        home.service_id().as_str(),
        &request,
        None,
        None,
    )
    .await?;
    ensure!(
        status == StatusCode::OK && replay == accepted,
        "remote Agent exact MIMI replay changed"
    );
    let id = original.event_id.to_string();
    let (stored, mut receipt, same_transaction) = tokio::task::spawn_blocking(move || ->Result<(Value,Value,bool)>{
        let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
        let row=db.query_one("SELECT e.envelope, a.payload, a.xmin=c.xmin FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk JOIN audit_logs a ON a.payload->>'mapped_event_id'=e.envelope->>'event_id' WHERE e.envelope->>'event_id'=$1 AND a.action='mimi.content_mapping'",&[&id])?;
        Ok((row.get(0),row.get(1),row.get(2)))
    }).await??;
    ensure!(
        same_transaction
            && stored == json!(original)
            && accepted["content_mapping_receipt"] == receipt
            && receipt["original_envelope_digest"] == arkret_canonical::canonical_sha256(&request)?,
        "remote Agent did not retain original Event, request and transaction"
    );
    let proof = serde_json::from_value(
        receipt
            .as_object_mut()
            .and_then(|v| v.remove("proof"))
            .context("mapping receipt proof")?,
    )?;
    arkret_signatures::verify_ed25519_payload_proof(
        &proof,
        &arkret_models_collaboration::mimi_operations::mimi_content_mapping_receipt_signature_bytes(&receipt)?,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: governor
                .federation_signing_key()?
                .verifying_key()
                .to_bytes()
                .to_vec(),
        },
    )?;
    println!(
        "[MIMI] accepted and replayed remote clear Agent original with transaction-signed G receipt"
    );
    Ok(())
}

pub async fn signed_post(
    server: &ArkretServer,
    path: &str,
    room: &str,
    provider: &str,
    body: &Value,
) -> Result<(StatusCode, Value)> {
    signed_post_inner(server, path, Some(room), provider, body, None).await
}

pub async fn read_provider_identifiers(
    server: &ArkretServer,
    provider: &str,
    request: &arkret_models_collaboration::mimi_operations::MimiIdentifierQueryRequestBody,
) -> Result<(StatusCode, Value)> {
    let outcome = provider_sdk(server, provider)?
        .mimi_identifier_query(request)
        .await?;
    Ok((StatusCode::OK, serde_json::to_value(outcome)?))
}

pub(super) fn provider_sdk(
    server: &ArkretServer,
    provider: &str,
) -> Result<arkret_http_client::Client> {
    server
        .sdk_builder_for(server.url("/").parse()?)?
        .allow_insecure_localhost()
        .build()?
        .with_mimi_provider_http_signer(
            server.service_id().clone(),
            server.service_id().clone(),
            arkret_wire::MimiUri::new(provider).map_err(anyhow::Error::msg)?,
            arkret_http_client::HttpMessageSigner::new(
                format!("{}#station-signing", server.service_did()),
                server.federation_signing_key()?,
            ),
        )
        .map_err(Into::into)
}

pub(crate) async fn signed_post_inner(
    server: &ArkretServer,
    path: &str,
    room: Option<&str>,
    provider: &str,
    body: &Value,
    provider_override: Option<&str>,
) -> Result<(StatusCode, Value)> {
    signed_post_with_mutation(server, path, room, provider, body, provider_override, None).await
}

async fn signed_post_with_mutation(
    server: &ArkretServer,
    path: &str,
    room: Option<&str>,
    provider: &str,
    body: &Value,
    provider_override: Option<&str>,
    tamper: Option<&str>,
) -> Result<(StatusCode, Value)> {
    signed_post_from(
        server,
        server,
        path,
        room,
        provider,
        body,
        provider_override,
        tamper,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn signed_post_from(
    server: &ArkretServer,
    source: &ArkretServer,
    path: &str,
    room: Option<&str>,
    provider: &str,
    body: &Value,
    provider_override: Option<&str>,
    tamper: Option<&str>,
) -> Result<(StatusCode, Value)> {
    use arkret_signatures::http_signature::{
        Component, ContentDigest, ContentDigestAlgorithm, SignedRequestParts, canonical_message,
        format_signature_input_component_list, parse_signature_input, sign_message,
    };
    // As in Client::mimi_submit_message, exact resends share the outer
    // transport key while a changed evidence body has a distinct key.
    // Derive this from JSON so malformed evidence reaches real admission.
    let message_key = if let Some(strand) = path
        .strip_prefix("/_arkret/peer/mimi/strands/")
        .and_then(|suffix| suffix.strip_suffix("/messages"))
    {
        Some(arkret_canonical::canonical_sha256(&(
            server.service_id(),
            strand,
            room.context("MIMI submission room")?,
            body,
        ))?)
    } else if path.ends_with("/update") || path.starts_with("/_arkret/peer/mimi/consents/") {
        Some(arkret_canonical::canonical_sha256(&(
            server.service_id(),
            path,
            room,
            body,
        ))?)
    } else {
        None
    };
    let mut body = arkret_canonical::canonical_json_bytes(body)?;
    match tamper {
        Some("wire-whitespace-resigned") => body.insert(0, b' '),
        Some("wire-duplicate-key-resigned") => {
            body = br#"{"notification":{"kind":"delivery"},"notification":{"kind":"delivery"}}"#
                .to_vec()
        }
        Some("wire-bad-json-resigned") => body = b"not json".to_vec(),
        _ => {}
    }
    let target = server.url(path);
    let url = reqwest::Url::parse(&target)?;
    let authority = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().context("host")?),
        None => url.host_str().context("host")?.to_owned(),
    };
    let digest = ContentDigest::compute(&body, ContentDigestAlgorithm::Sha256).wire_value;
    let mut headers = vec![
        ("content-type".into(), "application/json".into()),
        ("content-digest".into(), digest.clone()),
        ("provider-id".into(), provider.to_owned()),
        ("source-service-id".into(), source.service_id().to_string()),
        (
            "destination-service-id".into(),
            server.service_id().to_string(),
        ),
    ];
    if let Some(room) = room {
        headers.push(("mimi-room-uri".into(), room.to_owned()));
    }
    let mut covered = vec![
        Component::Method,
        Component::TargetUri,
        Component::Authority,
        Component::Header("content-digest".into()),
        Component::Header("provider-id".into()),
        Component::Header("source-service-id".into()),
        Component::Header("destination-service-id".into()),
    ];
    if room.is_some() {
        covered.push(Component::Header("mimi-room-uri".into()));
    }
    if let Some(key) = message_key {
        headers.push(("idempotency-key".into(), key));
        covered.push(Component::Header("idempotency-key".into()));
    } else if path == "/_arkret/peer/mimi/key-material/request" {
        let claim: arkret_models_crypto::KeyPackagesClaimRequestBody =
            serde_json::from_slice(&body)?;
        headers.push((
            "idempotency-key".into(),
            claim.claim_request_token.to_string(),
        ));
        covered.push(Component::Header("idempotency-key".into()));
    }
    if source.trust_domain() != server.trust_domain() {
        for (name, value) in [
            ("source-trust-domain", source.trust_domain().to_string()),
            (
                "destination-trust-domain",
                server.trust_domain().to_string(),
            ),
        ] {
            headers.push((name.into(), value));
            covered.push(Component::Header(name.into()));
        }
    }
    let now = arkret_canonical::Timestamp::now().as_second()
        + match tamper {
            Some("expired_window") => -601,
            Some("future_window") => 61,
            _ => 0,
        };
    let keyid = format!("{}#station-signing", source.service_did());
    let nonce =
        arkret_signatures::http_signature::fresh_transport_nonce().expect("transport randomness");
    let input = format!(
        "{};created={now};expires={};nonce=\"{nonce}\";keyid=\"{keyid}\";alg=\"ed25519\"",
        format_signature_input_component_list("sig1", &covered)?,
        now + 300
    );
    let parsed = parse_signature_input(&input)?;
    let transcript = canonical_message(
        &SignedRequestParts {
            method: "POST".into(),
            target_uri: target.clone(),
            authority,
            path: url::Url::parse(&target)?.path().to_owned(),
            headers: headers.clone(),
            body_digest: Some(digest),
        },
        &parsed,
    )?;
    let signature = sign_message(&transcript, &source.federation_signing_key()?);
    if tamper == Some("wire-whitespace-stale-digest") {
        body.insert(0, b' ');
    }
    if tamper == Some("body") {
        // Keep the body canonical to isolate the signature/digest boundary.
        let mut altered: Value = serde_json::from_slice(&body)?;
        altered["notification"]["kind"] = json!("delivery-corrupted");
        body = arkret_canonical::canonical_json_bytes(&altered)?;
    }
    let duplicate_digest = ContentDigest::compute(&body, ContentDigestAlgorithm::Sha256).wire_value;
    let mut request = server.http().post(target).body(body);
    for (name, value) in headers {
        if name == "content-digest" && tamper == Some("missing_digest") {
            continue;
        }
        let value = if name == "provider-id"
            && let Some(provider) = provider_override
        {
            provider.to_owned()
        } else if tamper == Some(name.as_str()) {
            format!("{value}x")
        } else {
            value
        };
        request = request.header(name, value);
    }
    if tamper != Some("missing_signature") {
        request = request
            .header("signature-input", input)
            .header("signature", format!("sig1=:{signature}:"));
    }
    if tamper == Some("duplicate_digest") {
        request = request.header("content-digest", duplicate_digest);
    }
    let mut request = request.build()?;
    if let Some(name) = tamper.and_then(|value| value.strip_prefix("missing-header:")) {
        request.headers_mut().remove(name);
    }
    let frozen = request.try_clone();
    let response = server.http().execute(request).await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    cotest_test_support::operation_observation::record_response(
        frozen.as_ref(),
        status.as_u16(),
        &bytes,
    )?;
    Ok((status, serde_json::from_slice(&bytes)?))
}
async fn counts(url: &str, realm: &str) -> Result<Vec<i64>> {
    let url = url.to_owned();
    let realm = realm.to_owned();
    tokio::task::spawn_blocking(move || -> Result<_>{
        let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
        let row=db.query_one("SELECT (SELECT count(*) FROM canonical_events WHERE realm_id=$1),(SELECT count(*) FROM stream_commits WHERE realm_id=$1),(SELECT count(*) FROM message_revision_current_states WHERE realm_id=$1),(SELECT count(*) FROM federation_outbox),(SELECT count(*) FROM event_federation_outbox),(SELECT count(*) FROM idempotency_keys),(SELECT count(*) FROM audit_logs WHERE action='mimi.content_mapping'),(SELECT count(*) FROM mimi_room_binding_current_states WHERE realm_id=$1)",&[&realm])?;
        Ok((0..8).map(|i|row.get(i)).collect())
    }).await?
}

pub async fn run() -> Result<()> {
    run_evidence().await.map(|_| ())
}

pub async fn run_evidence() -> Result<Option<(Vec<CaseExecutionResult>, Vec<CaseExecutionResult>)>>
{
    let mut admission = Vec::new();
    let Some(db) = database(GROUP)? else {
        return Ok(None);
    };
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        GROUP,
        &[station_env(&db.connect_url, &coauth)],
    )
    .await?
    else {
        skip_or_fail(GROUP, "prebuilt Coland unavailable")?;
        return Ok(None);
    };
    let server = group.server(0);
    let member = Member::provision(server, &coauth, "mimi-facade-owner", DEVICE).await?;
    let realm =
        create_realm_with_join_rule(&member.client, "MIMI facade live", "public", &[server])
            .await?;
    let strand = member.client.default_strand_id(&realm)?;
    let directory = directory::read(server).await?;
    let provider = directory.directory().mimi.provider_id.as_str();
    let room = format!("{provider}/rooms/{strand}");
    let path = format!("/_arkret/peer/mimi/strands/{strand}/messages");
    let original=member.client.author_event(&realm,EventKind::MessageCreate.as_str(),json!({
        "strand_id":strand,"track_name":"discussion","content":arkret::ContentBlock::text("from actual facade")
    })).await?;
    let body = json!({"event_submission":{"event":original}});
    let migration = migration_matrix(&member, &db.connect_url, &realm, &strand, provider).await?;
    let mut accepted_ref = None;
    let mut migrating_ref = None;
    for role in ["observer", "hub"] {
        let binding=member.client.author_event(&realm,EventKind::MimiRoomBinding.as_str(),json!({
            "profile":"ak.profile.mimi_interop.v1","mimi_room_uri":room,
            "binding_scope":{"realm_id":realm,"strand_id":strand},"hub_provider_id":server.service_id(),
            "local_provider_role":role,"status":if role=="observer"{"accepted"}else{"migrating"},
        })).await?;
        let commit =
            submit_and_expect_commit(&member.client, &member.account, DEVICE, &binding).await?;
        if role == "hub" {
            migrating_ref = Some(commit);
            break;
        }
        accepted_ref = Some(commit);
        let before = counts(&db.connect_url, &realm).await?;
        let (status, result) =
            signed_post(server, &path, &room, server.service_id().as_str(), &body).await?;
        ensure!(!status.is_success(), "observer message accepted");
        ensure!(
            result["reason_code"] == "mimi_observer_write_forbidden",
            "observer refusal identity: {result}"
        );
        ensure!(
            counts(&db.connect_url, &realm).await? == before,
            "observer rejection wrote durable effects"
        );
        record(&mut admission, "observer_binding_rejects_before_effects", 3);
    }
    let previous = accepted_ref.context("accepted binding")?;
    let migrating = migrating_ref.context("migrating binding")?;
    let resolved = member.client.author_event(&realm,EventKind::MimiRoomBinding.as_str(),json!({
        "profile":"ak.profile.mimi_interop.v1","mimi_room_uri":room,
        "binding_scope":{"realm_id":realm,"strand_id":strand},"hub_provider_id":server.service_id(),
        "local_provider_role":"hub","status":"accepted","migration_outcome":"completed",
        "migration_proof":{"previous_accepted_event_id":previous.event_ref,"previous_accepted_commit_id":previous.commit_id,
            "migrating_event_id":migrating.event_ref,"migrating_commit_id":migrating.commit_id},
    })).await?;
    submit_and_expect_commit(&member.client, &member.account, DEVICE, &resolved).await?;
    let sdk = provider_sdk(server, provider)?
        .with_mimi_room(arkret_wire::MimiRoomUri::new(room.clone()).map_err(anyhow::Error::msg)?)?;
    let result = serde_json::to_value(
        sdk.mimi_submit_message(
            &arkret_wire::StrandId::new(strand.as_str())?,
            &serde_json::from_value(body.clone())?,
        )
        .await?,
    )?;
    provider_client::run(
        server,
        &member,
        &coauth,
        &db.connect_url,
        &realm,
        &strand,
        provider,
    )
    .await?;
    record(&mut admission, "hub_binding_passes_observer_guard", 1);
    let follower_room_id = member.client.create_strand(&realm, "MIMI follower").await?;
    let wrong_group_strand = member
        .client
        .create_strand(&realm, "MIMI mismatched group")
        .await?;
    let follower_room = format!("{provider}/rooms/{follower_room_id}");
    let follower = member.client.author_event(&realm, EventKind::MimiRoomBinding.as_str(), json!({
        "profile":"ak.profile.mimi_interop.v1", "mimi_room_uri":follower_room,
        "binding_scope":{"realm_id":realm,"strand_id":follower_room_id}, "hub_provider_id":server.service_id(),
        "local_provider_role":"follower","status":"accepted"
    })).await?;
    submit_and_expect_commit(&member.client, &member.account, DEVICE, &follower).await?;
    let follower_event=member.client.author_event(&realm,EventKind::MessageCreate.as_str(),json!({
        "strand_id":follower_room_id,"track_name":"discussion","content":arkret::ContentBlock::text("from follower")
    })).await?;
    let mut follower_body = body.clone();
    follower_body["event_submission"]["event"] = json!(follower_event);
    let (follower_status, follower_result) = signed_post(
        server,
        &format!("/_arkret/peer/mimi/strands/{follower_room_id}/messages"),
        &follower_room,
        server.service_id().as_str(),
        &follower_body,
    )
    .await?;
    ensure!(
        follower_status.is_success(),
        "follower facade refused: {follower_result}"
    );
    record(&mut admission, "follower_binding_passes_observer_guard", 1);
    let event_ref = result["event_id"]
        .as_str()
        .context("MIMI service Event id")?;
    let url = db.connect_url.clone();
    let event_ref = event_ref.to_owned();
    let original = json!(original);
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
        let row=db.query_one("SELECT e.envelope FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE c.commit_json->>'event_id'=$1 AND e.state='committed'",&[&event_ref])?;
        let envelope:Value=row.get(0);
        ensure!(envelope==original,"facade changed the signed native Event");
        Ok(())
    }).await??;
    let claim_targets = key_material::join_targets(server, &coauth, &realm).await?;
    // An E2EE migration reuses a GroupInfo that the native MLS unit has
    // authenticated and committed, instead of trusting claimed group strings.
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: arkret_wire::RealmId::new(realm.clone())?,
    };
    let governance = arkret::MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut mls = member
        .mls_identity()
        .await?
        .create_group_with_governance_binding(&scope, &governance)?;
    let leaf = crate::scenarios::cross_station_mls_welcome::genesis_creator_leaf_authority(
        &mut mls, &member,
    )?;
    let (info, tree) = mls.public_group_state_bytes()?;
    let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&info, &tree);
    let info_ref = arkret_wire::BlobRef::from_bytes(&info).to_string();
    let tree_ref = arkret_wire::BlobRef::from_bytes(&tree).to_string();
    let genesis=member.client.author_event(&realm,EventKind::MlsGenesis.as_str(),json!({
        "cipher_suite":crate::scenarios::mls_lifecycle_live::ACTIVE_SUITE,"group_info_ref":info_ref,"ratchet_tree_ref":tree_ref,
        "governance_binding":governance,"creator_leaf_authority":leaf,
    })).await?;
    crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
        &member.client,
        &member.account,
        DEVICE,
        &genesis,
        &genesis_public,
    )
    .await?;
    let group_id = scope.canonical_mls_group_id()?;
    let mut native_binding = json!({"profile":"ak.profile.mimi_interop.v1","mimi_room_uri":room,
        "binding_scope":{"realm_id":realm,"strand_id":strand},"hub_provider_id":server.service_id(),
        "local_provider_role":"hub","status":"migrating","mls_group_id":group_id});
    let migrating = member
        .client
        .author_event(
            &realm,
            EventKind::MimiRoomBinding.as_str(),
            native_binding.clone(),
        )
        .await?;
    let migrating_commit =
        submit_and_expect_commit(&member.client, &member.account, DEVICE, &migrating).await?;
    native_binding["status"] = json!("accepted");
    native_binding["migration_outcome"] = json!("completed");
    // Read the exact accepted Commit; arbitrary lineage IDs cannot authorize migration.
    let accepted_commit_url = db.connect_url.clone();
    let accepted_event_id = resolved.event_id.to_string();
    let previous_accepted_commit_id = tokio::task::spawn_blocking(move || -> Result<String> {
        let mut db = postgres::Client::connect(&accepted_commit_url, postgres::NoTls)?;
        Ok(db
            .query_one(
                "SELECT commit_id FROM stream_commits WHERE commit_json->>'event_id'=$1",
                &[&accepted_event_id],
            )?
            .get(0))
    })
    .await??;
    native_binding["migration_proof"] = json!({
        "previous_accepted_event_id":resolved.event_id,
        "previous_accepted_commit_id":previous_accepted_commit_id,
        "migrating_event_id":migrating.event_id,
        "migrating_commit_id":migrating_commit.commit_id
    });
    let native = member
        .client
        .author_event(&realm, EventKind::MimiRoomBinding.as_str(), native_binding)
        .await?;
    submit_and_expect_commit(&member.client, &member.account, DEVICE, &native).await?;
    for mutation in ["verified_group_info", "binding_group", "current_scope"] {
        let other_scope = arkret_wire::ScopeRef::Realm {
            realm_id: arkret_wire::RealmId::from_event_id(&genesis.event_id),
        };
        let other_group = other_scope.canonical_mls_group_id()?;
        let claimed_group = group_id.clone();
        // Exercise a real authenticated GroupInfo with the wrong group, and
        // an independent current scope mismatch. Test-only storage injection
        // models a drifted read frontier; the signed Realm history stays intact.
        let saved_frontier = if mutation == "verified_group_info" || mutation == "current_scope" {
            let replacement_state = if mutation == "verified_group_info" {
                let governance =
                    arkret::MlsGovernanceBindingPayload::new(other_scope.clone(), None, 0, 0, 0)?;
                let other = member
                    .mls_identity()
                    .await?
                    .create_group_with_governance_binding(&other_scope, &governance)?;
                let (info, tree) = other.public_group_state_bytes()?;
                Some(
                    arkret_mls::MlsPublicGroupTracker::from_external(
                        &info,
                        &tree,
                        other_group.as_str(),
                        0,
                    )?
                    .export_state()?,
                )
            } else {
                None
            };
            let url = db.connect_url.clone();
            let realm_copy = realm.clone();
            let mutation = mutation.to_owned();
            // Retain the owning Realm required by the database constraint while
            // substituting a different effective scope and derived MLS group.
            let replacement_scope = serde_json::to_value(arkret_wire::ScopeRef::Call {
                parent_scope: Box::new(arkret_wire::ScopeRef::realm(arkret_wire::RealmId::new(
                    realm.clone(),
                )?)),
                call_id: arkret_wire::CallId::from_event_id(&genesis.event_id),
            })?;
            Some(
                tokio::task::spawn_blocking(move || -> Result<(Value, Vec<u8>)> {
                    let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
                    let row = db.query_one(
                        "SELECT value,public_state FROM mls_group_current_states WHERE realm_id=$1",
                        &[&realm_copy],
                    )?;
                    let value: Value = row.get(0);
                    let public_state: Vec<u8> = row.get(1);
                    if mutation == "verified_group_info" {
                        db.execute(
                            "UPDATE mls_group_current_states SET public_state=$2 WHERE realm_id=$1",
                            &[
                                &realm_copy,
                                &replacement_state.context("replacement public state")?,
                            ],
                        )?;
                    } else {
                        let mut replacement = value.clone();
                        replacement["effective_scope"] = replacement_scope;
                        db.execute(
                            "UPDATE mls_group_current_states SET value=$2 WHERE realm_id=$1",
                            &[&realm_copy, &replacement],
                        )?;
                    }
                    Ok((value, public_state))
                })
                .await??,
            )
        } else {
            None
        };
        let room_id = if mutation == "binding_group" {
            wrong_group_strand.clone()
        } else {
            strand.clone()
        };
        let addressed_room = format!("{provider}/rooms/{room_id}");
        if mutation == "binding_group" {
            let wrong=member.client.author_event(&realm,EventKind::MimiRoomBinding.as_str(),json!({
                "profile":"ak.profile.mimi_interop.v1","mimi_room_uri":addressed_room,"binding_scope":{"realm_id":realm,"strand_id":room_id},
                "hub_provider_id":server.service_id(),"local_provider_role":"hub","status":"accepted","mls_group_id":other_group})).await?;
            submit_and_expect_commit(&member.client, &member.account, DEVICE, &wrong).await?;
        }
        let rejected_event=member.client.author_event(&realm,EventKind::MessageRedact.as_str(),json!({"message_id":arkret_wire::MessageId::from_event_id(&serde_json::from_value(result["event_id"].clone())?)})).await?;
        let rejected =
            json!({"event_submission":{"event":rejected_event},"mls_group_id":claimed_group});
        let before = counts(&db.connect_url, &realm).await?;
        let (status, result) = signed_post(
            server,
            &format!("/_arkret/peer/mimi/strands/{room_id}/messages"),
            &addressed_room,
            server.service_id().as_str(),
            &rejected,
        )
        .await?;
        ensure!(
            !status.is_success() && result["reason_code"] == "mimi_governance_binding_mismatch",
            "{mutation} escaped group guard: {result}"
        );
        ensure!(
            counts(&db.connect_url, &realm).await? == before,
            "{mutation} wrote Event/Commit/current/outbox/receipt"
        );
        if let Some((value, public_state)) = saved_frontier {
            let url = db.connect_url.clone();
            let realm_copy = realm.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
                db.execute("UPDATE mls_group_current_states SET value=$2,public_state=$3 WHERE realm_id=$1", &[&realm_copy,&value,&public_state])?;
                Ok(())
            }).await??;
        }
        record(
            &mut admission,
            match mutation {
                "verified_group_info" => "verified_group_info_group_id_mismatch",
                "binding_group" => "room_binding_group_id_mismatch",
                _ => "current_scope_derived_group_id_mismatch",
            },
            2,
        );
    }
    // A real standard Bearer session still has to authenticate the Provider.
    let consent = arkret_models_collaboration::mimi_operations::MimiRequestConsentRequestBody {
        requester_actor_id: member.actor.clone(),
        holder_account_id: member.account.clone(),
        purpose: arkret_models_collaboration::objects::mimi::MimiConsentPurpose::VoiceCall,
        strand_id: None,
        expires_at: None,
        proofs: vec![],
    };
    let result = expect_json(
        member
            .client
            .post("/_arkret/peer/mimi/consents/request")
            .canonical_json(&consent)?,
        StatusCode::UNAUTHORIZED,
    )
    .await?;
    ensure!(
        result["type"]
            .as_str()
            .is_some_and(|kind| kind.ends_with("http_signature_required")),
        "Bearer shortcut survived: {result}"
    );
    key_material::run(
        server,
        &member,
        &claim_targets,
        &db.connect_url,
        &realm,
        &strand,
        provider,
    )
    .await?;
    Ok(Some((admission, migration)))
}

fn record(results: &mut Vec<CaseExecutionResult>, case: &str, assertions: usize) {
    results.push(CaseExecutionResult {
        case_id: case.into(),
        assertions,
    });
}

async fn reject_binding(
    member: &Member,
    database: &str,
    realm: &str,
    payload: Value,
    reason: &str,
) -> Result<()> {
    let before = counts(database, realm).await?;
    let event = member
        .client
        .author_event(realm, EventKind::MimiRoomBinding.as_str(), payload)
        .await?;
    let response = member
        .client
        .post("/_arkret/self/events")
        .canonical_json(&crate::publication::initial_submission(event, "")?)?
        .send()
        .await?;
    let status = response.status();
    let problem: Value = response.json().await?;
    ensure!(
        !status.is_success() && problem.to_string().contains(reason),
        "binding refusal: {status}: {problem}"
    );
    ensure!(
        before == counts(database, realm).await?,
        "rejected binding wrote durable effects"
    );
    Ok(())
}

async fn migration_matrix(
    member: &Member,
    database: &str,
    realm: &str,
    strand: &str,
    provider: &str,
) -> Result<Vec<CaseExecutionResult>> {
    let mut results = Vec::new();
    let binding = |room: &str, status: &str, role: &str| {
        json!({
            "profile":"ak.profile.mimi_interop.v1", "mimi_room_uri":format!("{provider}/rooms/{room}"),
            "binding_scope":{"realm_id":realm,"strand_id":strand},"hub_provider_id":member.actor.fixed_route_service_id().expect("Human fixture has a fixed Station route"),
            "local_provider_role":role,"status":status
        })
    };
    let author = |payload| {
        member
            .client
            .author_event(realm, EventKind::MimiRoomBinding.as_str(), payload)
    };
    let other = author(binding("matrix-other", "accepted", "hub")).await?;
    let other_commit =
        submit_and_expect_commit(&member.client, &member.account, DEVICE, &other).await?;
    for outcome in ["completed", "rolled_back"] {
        let room = format!("matrix-{outcome}");
        let original = binding(&room, "accepted", "observer");
        let first = author(original.clone()).await?;
        let first_commit =
            submit_and_expect_commit(&member.client, &member.account, DEVICE, &first).await?;
        let candidate = binding(&room, "migrating", "hub");
        let first_migrating = author(candidate.clone()).await?;
        let first_migrating_commit =
            submit_and_expect_commit(&member.client, &member.account, DEVICE, &first_migrating)
                .await?;
        let proof = |accepted: &arkret_wire::StreamCommit,
                     migrating: &arkret_wire::StreamCommit| {
            json!({
                "previous_accepted_event_id":accepted.event_ref,"previous_accepted_commit_id":accepted.commit_id,
                "migrating_event_id":migrating.event_ref,"migrating_commit_id":migrating.commit_id
            })
        };
        // Install a real superseded accepted binding; non-adjacency is tested
        // against accepted history, rather than a nonexistent or forged ID.
        let mut rollback = original.clone();
        rollback["migration_outcome"] = json!("rolled_back");
        rollback["migration_proof"] = proof(&first_commit, &first_migrating_commit);
        let rollback = author(rollback).await?;
        let accepted =
            submit_and_expect_commit(&member.client, &member.account, DEVICE, &rollback).await?;
        let migrating = author(candidate.clone()).await?;
        let migrating =
            submit_and_expect_commit(&member.client, &member.account, DEVICE, &migrating).await?;
        let mut resolved = if outcome == "completed" {
            candidate.clone()
        } else {
            original.clone()
        };
        resolved["status"] = json!("accepted");
        resolved["migration_outcome"] = json!(outcome);
        resolved["migration_proof"] = proof(&accepted, &migrating);
        if outcome == "completed" {
            for case in [
                "outcome_without_proof",
                "proof_without_outcome",
                "both_migration_fields_missing",
                "stale_migrating_commit",
                "cross_room_previous_event",
                "non_adjacent_previous_event",
                "completed_with_previous_topology",
                "rolled_back_with_candidate_topology",
            ] {
                let mut bad = resolved.clone();
                match case {
                    "outcome_without_proof" => {
                        bad.as_object_mut().unwrap().remove("migration_proof");
                    }
                    "proof_without_outcome" => {
                        bad.as_object_mut().unwrap().remove("migration_outcome");
                    }
                    "both_migration_fields_missing" => {
                        bad.as_object_mut().unwrap().remove("migration_proof");
                        bad.as_object_mut().unwrap().remove("migration_outcome");
                    }
                    "stale_migrating_commit" => {
                        bad["migration_proof"]["migrating_commit_id"] =
                            json!(first_migrating_commit.commit_id)
                    }
                    "cross_room_previous_event" => {
                        bad["migration_proof"]["previous_accepted_event_id"] =
                            json!(other_commit.event_ref);
                        bad["migration_proof"]["previous_accepted_commit_id"] =
                            json!(other_commit.commit_id);
                    }
                    "non_adjacent_previous_event" => {
                        bad["migration_proof"]["previous_accepted_event_id"] =
                            json!(first_commit.event_ref);
                        bad["migration_proof"]["previous_accepted_commit_id"] =
                            json!(first_commit.commit_id);
                    }
                    "completed_with_previous_topology" => {
                        bad["local_provider_role"] = json!("observer")
                    }
                    _ => bad["migration_outcome"] = json!("rolled_back"),
                }
                if matches!(case, "outcome_without_proof" | "proof_without_outcome") {
                    let before = counts(database, realm).await?;
                    let decoded: Result<
                        arkret_models_collaboration::events_payloads::mimi::MimiRoomBindingPayload,
                        _,
                    > = serde_json::from_value(bad);
                    ensure!(
                        decoded
                            .map(|value| value.validate_shape().is_err())
                            .unwrap_or(true),
                        "{case} passed production shape validation"
                    );
                    ensure!(
                        before == counts(database, realm).await?,
                        "schema refusal wrote effects"
                    );
                } else {
                    reject_binding(
                        member,
                        database,
                        realm,
                        bad,
                        "mimi_room_binding_migration_proof_invalid",
                    )
                    .await?;
                }
                record(&mut results, case, 2);
            }
        }
        let resolved_event = author(resolved.clone()).await?;
        submit_and_expect_commit(&member.client, &member.account, DEVICE, &resolved_event).await?;
        record(
            &mut results,
            if outcome == "completed" {
                "completed_candidate_topology"
            } else {
                "rolled_back_previous_topology"
            },
            2,
        );
        if outcome == "completed" {
            let proposed = binding("matrix-proposed", "proposed", "hub");
            let proposed_event = author(proposed.clone()).await?;
            submit_and_expect_commit(&member.client, &member.account, DEVICE, &proposed_event)
                .await?;
            let mut bad = proposed;
            bad["status"] = json!("accepted");
            bad["migration_outcome"] = json!("completed");
            bad["migration_proof"] = proof(&accepted, &migrating);
            reject_binding(
                member,
                database,
                realm,
                bad,
                "mimi_room_binding_migration_proof_invalid",
            )
            .await?;
            record(&mut results, "migration_fields_on_other_transition", 2);
        }
    }
    // Selected topology itself claims a scope-derived group, but no native MLS
    // GroupInfo has been accepted for that scope at this cut.
    let room = "matrix-unaccepted-group";
    let initial = author(binding(room, "accepted", "hub")).await?;
    let initial =
        submit_and_expect_commit(&member.client, &member.account, DEVICE, &initial).await?;
    let mut candidate = binding(room, "migrating", "hub");
    candidate["mls_group_id"] = json!(
        arkret_wire::ScopeRef::Realm {
            realm_id: arkret_wire::RealmId::new(realm.to_owned())?
        }
        .canonical_mls_group_id()?
    );
    let event = author(candidate.clone()).await?;
    let migrating =
        submit_and_expect_commit(&member.client, &member.account, DEVICE, &event).await?;
    candidate["status"] = json!("accepted");
    candidate["migration_outcome"] = json!("completed");
    candidate["migration_proof"] = json!({"previous_accepted_event_id":initial.event_ref,"previous_accepted_commit_id":initial.commit_id,"migrating_event_id":migrating.event_ref,"migrating_commit_id":migrating.commit_id});
    reject_binding(
        member,
        database,
        realm,
        candidate,
        "mimi_room_binding_migration_proof_invalid",
    )
    .await?;
    record(&mut results, "target_mls_group_not_current", 2);
    // Stateful refusals must run before the accepting transition. Return
    // their evidence in the normative fixture order for the completeness gate.
    // Unknown, duplicate or missing cases still fail that gate.
    let fixture_order = [
        "completed_candidate_topology",
        "rolled_back_previous_topology",
        "outcome_without_proof",
        "proof_without_outcome",
        "both_migration_fields_missing",
        "stale_migrating_commit",
        "cross_room_previous_event",
        "non_adjacent_previous_event",
        "completed_with_previous_topology",
        "rolled_back_with_candidate_topology",
        "target_mls_group_not_current",
        "migration_fields_on_other_transition",
    ];
    results.sort_by_key(|result| {
        fixture_order
            .iter()
            .position(|case| *case == result.case_id)
            .unwrap_or(usize::MAX)
    });
    Ok(results)
}

/// A registered authenticated facade cannot derive identity from Consent.
pub async fn verify_consent_identifier_exclusions(
    member: &Member,
    peer: &arkret_wire::ActorId,
    server: &ArkretServer,
) -> Result<()> {
    use arkret_models_collaboration::mimi_operations::{
        MimiIdentifierQueryRequestBody, MimiIdentifierQueryResponseBody,
    };
    use arkret_models_collaboration::objects::mimi::{MimiIdentifier, MimiIdentifierKind};
    use arkret_models_kernel::events_payloads::consent::{
        ConsentPeer, ConsentPermission, ConsentReplacePayload,
    };

    use crate::scenarios::invite_service_fanout_live::{read_consent_set, submit_consent_set};
    let consent_peer = ConsentPeer::Actor {
        actor_id: peer.clone(),
    };
    let (expected_commit_id, mut permissions) =
        read_consent_set(&member.client, &consent_peer).await?;
    permissions.retain(|p| p.consent_scope != arkret_wire::ConsentScope::Presence);
    permissions.push(ConsentPermission {
        consent_scope: arkret_wire::ConsentScope::Presence,
        not_before: None,
        expires_at: None,
        constraints: None,
        evidence_ref: None,
        reason: None,
    });
    submit_consent_set(
        &member.client,
        ConsentReplacePayload {
            peer: consent_peer.clone(),
            expected_commit_id,
            permissions,
        },
    )
    .await?;
    let directory = directory::read(server).await?;
    let provider = directory.directory().mimi.provider_id.as_str();
    for revoked in [false, true] {
        if revoked {
            let (expected_commit_id, mut permissions) =
                read_consent_set(&member.client, &consent_peer).await?;
            permissions.retain(|p| p.consent_scope != arkret_wire::ConsentScope::Presence);
            submit_consent_set(
                &member.client,
                ConsentReplacePayload {
                    peer: consent_peer.clone(),
                    expected_commit_id,
                    permissions,
                },
            )
            .await?;
        }
        let request = MimiIdentifierQueryRequestBody {
            identifiers: ["opaque", "did", "phone", "email"]
                .into_iter()
                .enumerate()
                .map(|(index, kind)| {
                    Ok(MimiIdentifier {
                        kind: serde_json::from_value::<MimiIdentifierKind>(json!(kind))?,
                        identifier_commitment: arkret_wire::Hash::new(format!(
                            "sha256:{}",
                            format!("{:02x}", index + 1).repeat(32)
                        ))?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            requester_id: None,
            privacy_profile: None,
        };
        let response: MimiIdentifierQueryResponseBody = provider_sdk(server, provider)?
            .mimi_identifier_query(&request)
            .await?;
        ensure!(response.matches.len() == request.identifiers.len());
        for (requested, matched) in request.identifiers.iter().zip(&response.matches) {
            ensure!(
                requested.identifier_commitment == matched.identifier_commitment
                    && !matched.matched
                    && matched.mimi_uri.is_none()
                    && matched.subject_id.is_none(),
                "MIMI exposed a private match or handoff"
            );
        }
    }
    crate::scenarios::directory_service::verify_consent_discovery_exclusions().await?;
    eprintln!(
        "[consent-exclusion] active_revoked_facade_queries=2 commitments=8 matched=0 identity_handoff=0"
    );
    Ok(())
}

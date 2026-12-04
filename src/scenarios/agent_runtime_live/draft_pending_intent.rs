//! Native draft admission and holder consumption against independent real services.

use std::collections::{BTreeMap, BTreeSet};

use arkret_crypto::account_data_crypto::{open_account_data_value, seal_account_data_value};
use arkret_crypto::hpke::{
    open_x25519_chacha20poly1305, seal_x25519_chacha20poly1305, x25519_public_key,
};
use arkret_models_collaboration::events_payloads::account_data::agent_draft_account_data_key;
use arkret_models_collaboration::events_payloads::agent::{
    AgentDraftAccountDataValue, AgentDraftContentHandoffPlaintext,
};
use arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame;
use arkret_models_collaboration::sync_frames::demand_sync::AccountBaselineChannel;
use serde_json::Value;

use super::*;
use crate::conformance::{CaseExecutionResult, SuiteExecutionResult, load_fixture_value};
use crate::harness::CanonicalJsonBody;

pub const ENTRYPOINT: &str = "ak.suite.agent.draft_pending_intent.v1";
pub const FIXTURE: &str = "agent-draft-pending-intent-fixture.json";
pub const REVIEWED_CASES: [&str; 5] = [
    "pending_intent_create_replay_conflict",
    "controller_read_and_content_handoff",
    "holder_cas_consumption_and_recovery",
    "account_subscribe_projection",
    "expiry_and_retention",
];

struct Draft {
    event: Event,
    content: Value,
    plaintext: Value,
    transcript: Vec<u8>,
    key: String,
}

struct Fixture {
    deployment: ActualAgentDeployment,
    agent: AgentRuntimeSession,
    account_secret: zeroize::Zeroizing<[u8; 32]>,
    other: TestActorClient,
    target: RealmId,
}

#[derive(Default)]
struct Ledger(BTreeMap<&'static str, BTreeSet<&'static str>>);

impl Ledger {
    fn record(&mut self, group: &'static str, variant: &'static str) -> Result<()> {
        ensure!(
            self.0.entry(group).or_default().insert(variant),
            "duplicate draft evidence {group}/{variant}"
        );
        println!(
            "[draft-variant] {}",
            json!({"entrypoint":ENTRYPOINT,"case_id":group,"variant":variant,"executed":true})
        );
        Ok(())
    }

    fn finish(self) -> Result<SuiteExecutionResult> {
        let fixture = load_fixture_value(FIXTURE)?;
        let cases = fixture["cases"]
            .as_array()
            .context("canonical draft cases")?;
        let mut results = Vec::new();
        ensure!(
            cases.len() == REVIEWED_CASES.len(),
            "draft case inventory changed"
        );
        for (case, expected_name) in cases.iter().zip(REVIEWED_CASES) {
            ensure!(
                case["name"] == expected_name,
                "draft canonical case order changed"
            );
            let expected = case["variants"]
                .as_array()
                .context("draft variants")?
                .iter()
                .map(|value| value.as_str().context("draft variant name"))
                .collect::<Result<BTreeSet<_>>>()?;
            let actual = self
                .0
                .get(expected_name)
                .context(format!("draft case not executed: {expected_name}"))?;
            ensure!(
                actual == &expected,
                "draft variant evidence differs for {expected_name}: expected {expected:?}, got {actual:?}"
            );
            results.push(CaseExecutionResult {
                case_id: expected_name.to_owned(),
                assertions: actual.len(),
            });
        }
        ensure!(
            self.0.len() == cases.len(),
            "unexpected draft evidence case"
        );
        Ok(SuiteExecutionResult {
            entrypoint: ENTRYPOINT,
            fixture: FIXTURE,
            cases: results,
        })
    }
}

impl Fixture {
    async fn establish() -> Result<Self> {
        ensure!(
            crate::scenarios::_helpers::live_gate::live_services_required(),
            "draft suite requires live services; skipped setup is not evidence"
        );
        let deployment =
            coauth_session_evidence::actual_agent_deployment("draft-pending-intent").await?;
        let created = deployment
            .controller
            .create_realm_with(json!({
                "title":"Draft reference privacy", "public":false,"join_rule":"public",
                "plaintext_visible_services":[deployment.station.service_id()],
            }))
            .await?;
        let target = RealmId::new(created["realm_id"].as_str().context("draft target Realm")?)?;
        let other = additional_controller(
            &deployment,
            "draft-outsider",
            "ak:device:01904100-0000-7000-8000-000000002302",
        )
        .await?;
        let operations = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(
            runtime_operations().into_iter().chain([
                ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
                ServiceOperationId::SELF_ACCOUNT_DATA_RESOURCE_REPLACE_V1,
                ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            ]),
        )?;
        let operations = operations.iter().map(String::as_str).collect::<Vec<_>>();
        let agent = AgentRuntimeSession::establish_observed(
            &deployment.station,
            AgentSessionIssuer::Coauth {
                base: deployment.coauth.base_url(),
                database_url: &deployment.coauth.pg.connect_url,
            },
            &deployment.controller,
            &deployment.account,
            "draft-pending-agent",
            requested_scope(&operations)?,
            None,
        )
        .await?;
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret)
            .map_err(|error| anyhow::anyhow!("holder secret entropy: {error}"))?;
        Ok(Self {
            deployment,
            agent,
            account_secret: zeroize::Zeroizing::new(secret),
            other,
            target,
        })
    }

    fn database(&self) -> Result<&str> {
        self.deployment
            .station
            .configured_database_url()
            .context("draft Station database")
    }

    fn draft(&self, label: &str, lifetime: chrono::Duration) -> Result<Draft> {
        let principal = self
            .deployment
            .controller
            .principal
            .as_ref()
            .context("canonical controller custody")?;
        let private = principal
            .device_hpke_private_key
            .as_ref()
            .context("native accepted Device HPKE custody is required")?;
        let public = x25519_public_key(private)?;
        let mut multikey = vec![0xec, 0x01];
        multikey.extend_from_slice(&public);
        let hpke_key = arkret_canonical::encode_multibase_base58btc(multikey);
        let hpke_digest = arkret_canonical::sha256_digest(hpke_key.as_bytes());
        let now = arkret_canonical::normalize_timestamp_canonical(Utc::now());
        let expires = now + lifetime;
        let draft_id = format!("{label}-{}", unique_uuid7());
        let content =
            json!({"kind":"ak.content.text","body":format!("holder-only draft {draft_id}")});
        let content_digest = arkret_canonical::canonical_sha256(&content)?;
        let target = json!({"kind":"realm","realm_id":self.target});
        let plaintext = json!({
            "schema":"ak.schema.agent_draft_content_handoff_plaintext.v1", "draft_id":draft_id,
            "agent_id":self.agent.agent_account.principal_id, "content":content,"content_digest":content_digest,
            "created_at":arkret_canonical::format_timestamp_canonical(now),"expires_at":arkret_canonical::format_timestamp_canonical(expires),
        });
        let _: AgentDraftContentHandoffPlaintext = serde_json::from_value(plaintext.clone())?;
        let transcript = arkret_canonical::canonical_json_bytes(&json!({
            "schema":"ak.agent_draft_content_handoff.v1","controller_account_id":self.deployment.account,
            "agent_id":self.agent.agent_account.principal_id,"draft_id":draft_id,"proposed_action":"ak.message.create",
            "target":target,"content_digest":content_digest,"created_at":plaintext["created_at"],"expires_at":plaintext["expires_at"],
            "recipient_device_id":principal.device_id,"recipient_hpke_key_digest":hpke_digest,
        }))?;
        let sealed = seal_x25519_chacha20poly1305(
            &public,
            &arkret_canonical::canonical_json_bytes(&plaintext)?,
            &transcript,
            &transcript,
        )?;
        let bytes = arkret_canonical::base64url_decode(sealed)?;
        let payload = json!({
            "draft_id":draft_id,"agent_id":self.agent.agent_account.principal_id,"controller_account_id":self.deployment.account,
            "proposed_action":"ak.message.create","target":target,"content_digest":content_digest,
            "created_at":plaintext["created_at"],"expires_at":plaintext["expires_at"],
            "content_handoff":{"scheme":"ak.hpke_x25519_aead_chacha20poly1305.v1","recipients":[{
                "recipient_device_id":principal.device_id,"recipient_hpke_key_digest":hpke_digest,
                "enc":arkret_canonical::base64url_encode(&bytes[..32]),"ciphertext":arkret_canonical::base64url_encode(&bytes[32..]),
                "ciphertext_digest":arkret_canonical::sha256_digest(&bytes[32..]),
            }]},
        });
        let event = self.agent.author_scoped_event(
            arkret_wire::EventKind::AgentDraftPropose,
            ScopeRef::Realm {
                realm_id: self.agent.agent_pcr.clone(),
            },
            payload,
            Vec::new(),
        )?;
        let key = agent_draft_account_data_key(&self.agent.agent_account.principal_id, &draft_id)?;
        Ok(Draft {
            event,
            content,
            plaintext,
            transcript,
            key,
        })
    }

    fn resign(&self, original: &Event, payload: Value) -> Result<Event> {
        self.agent.author_scoped_event(
            original.kind.clone(),
            ScopeRef::Realm {
                realm_id: self.agent.agent_pcr.clone(),
            },
            payload,
            Vec::new(),
        )
    }

    async fn propose(&self, draft: &Draft) -> Result<Value> {
        let response = submit_actor_private(&self.agent.runtime, &draft.event).await?;
        let status = response.status();
        let value: Value = response.json().await?;
        ensure!(
            status == StatusCode::OK,
            "draft proposal was refused: {status} {value}"
        );
        let typed: arkret_wire::ActorPrivateEventSubmitResponseBody =
            serde_json::from_value(value.clone())?;
        ensure!(
            matches!(typed, arkret_wire::ActorPrivateEventSubmitResponseBody::AgentDraftPropose { accepted_event_id } if accepted_event_id == draft.event.event_id)
        );
        let row = self.row(&draft.event).await?;
        ensure!(
            row["state"] == "available"
                && row["accepted_event_id"] == draft.event.event_id.as_str()
        );
        ensure!(row["content_handoff"] == draft.event.payload["content_handoff"]);
        Ok(value)
    }

    async fn row(&self, event: &Event) -> Result<Value> {
        let url = self.database()?.to_owned();
        let id = event.event_id.to_string();
        tokio::task::spawn_blocking(move || -> Result<Value> {
            let mut connection = postgres::Client::connect(&url, postgres::NoTls)?;
            let row = connection.query_one(
                "SELECT to_jsonb(p) FROM agent_draft_pending_intents p WHERE accepted_event_id=$1",
                &[&id],
            )?;
            Ok(row.get(0))
        })
        .await?
    }

    async fn footprint(&self) -> Result<Value> {
        crate::scenarios::_helpers::acceptance_footprint::acceptance_rows_with_account_data(
            self.database()?,
        )
        .await
    }

    async fn refused(&self, response: reqwest::Response, before: Value, code: &str) -> Result<()> {
        let status = response.status();
        let problem: arkret_wire::Problem = response.json().await?;
        let expected_status = arkret_wire::ErrorCode::from_wire(code)
            .context("registered draft refusal code")?
            .http_status_in(arkret_wire::error_codes::ErrorStatusContext::ProtectedResource);
        ensure!(
            status.as_u16() == expected_status
                && problem.status == expected_status
                && problem.code() == code,
            "expected {code}, got {status} {problem:?}"
        );
        ensure!(
            self.footprint().await? == before,
            "draft refusal changed accepting state"
        );
        Ok(())
    }

    async fn subscribe(&self, client: &TestActorClient, after: Option<&str>) -> Result<Value> {
        let mut request = client.get("/_arkret/self/account/subscribe");
        if let Some(after) = after {
            request = request.query(&[("after", after), ("catchup", "true")]);
        }
        let frame = crate::harness::expect_account_subscribe_delta(request, StatusCode::OK).await?;
        let typed: arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame = serde_json::from_value(frame.clone())?;
        typed.validate()?;
        Ok(frame)
    }

    fn holder_event(
        &self,
        draft: &Draft,
        key: &str,
        revision: u64,
        source: Option<&EventId>,
    ) -> Result<Event> {
        let plaintext = json!({
            "schema":"ak.schema.agent_draft.v1","draft_id":draft.event.payload["draft_id"],
            "agent_id":self.agent.agent_account.principal_id,"proposed_action":"ak.message.create","target":draft.event.payload["target"],
            "content":draft.content,"content_digest":draft.event.payload["content_digest"],"source_pending_event_id":draft.event.event_id,
            "workflow_state":"proposed","created_at":draft.plaintext["created_at"],"expires_at":draft.plaintext["expires_at"],
        });
        let _: AgentDraftAccountDataValue = serde_json::from_value(plaintext.clone())?;
        let actor = ActorId::account(self.deployment.account.clone());
        let encrypted = seal_account_data_value(&self.account_secret, &actor, key, &plaintext)?;
        ensure!(
            open_account_data_value(&self.account_secret, &actor, key, &encrypted)? == plaintext
        );
        let mut payload =
            json!({"key":key,"expected_server_revision":revision,"encrypted_payload":encrypted});
        if let Some(source) = source {
            payload["source_pending_event_id"] = json!(source);
        }
        let principal = self
            .deployment
            .controller
            .principal
            .as_ref()
            .context("holder native Device")?;
        actor_private_event(
            arkret_wire::EventKind::AccountDataSet,
            &self.deployment.account,
            &principal.pcr_realm_id,
            payload,
            &DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
                .map_err(anyhow::Error::msg)?,
            principal.device_signing_key.to_bytes(),
        )
    }

    async fn set(&self, event: &Event) -> Result<reqwest::Response> {
        Ok(self
            .deployment
            .controller
            .put(&format!(
                "/_arkret/self/account-data/{}",
                event.payload["key"].as_str().context("set key")?
            ))
            .canonical_json(
                &arkret_models_identity::account::AccountDataReplaceRequestBody {
                    set_event: arkret_wire::EventAdmissionSubmission::new(event.clone()),
                },
            )?
            .send()
            .await?)
    }

    async fn sql(&self, statement: &str) -> Result<()> {
        let url = self.database()?.to_owned();
        let statement = statement.to_owned();
        tokio::task::spawn_blocking(move || -> Result<()> {
            postgres::Client::connect(&url, postgres::NoTls)?.batch_execute(&statement)?;
            Ok(())
        })
        .await?
    }

    async fn entry(&self, draft: &Draft) -> Result<Value> {
        let response = self
            .deployment
            .controller
            .get(&format!("/_arkret/self/account-data/{}", draft.key))
            .send()
            .await?;
        let status = response.status();
        let value: Value = response.json().await?;
        ensure!(
            status == StatusCode::OK,
            "holder Account Data read failed: {status} {value}"
        );
        Ok(value)
    }

    async fn accepted_set(&self, event: &Event, revision: u64) -> Result<Value> {
        let response = self.set(event).await?;
        let status = response.status();
        let entry: Value = response.json().await?;
        ensure!(
            status == StatusCode::OK && entry["revision"] == revision,
            "holder set failed: {status} {entry}"
        );
        Ok(entry)
    }
}

async fn create_replay_conflict(f: &Fixture, ledger: &mut Ledger) -> Result<()> {
    const GROUP: &str = "pending_intent_create_replay_conflict";
    let draft = f.draft("create", chrono::Duration::hours(1))?;
    let accepted = f.propose(&draft).await?;
    let url = f.database()?.to_owned();
    let id = draft.event.event_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut connection = postgres::Client::connect(&url,postgres::NoTls)?;
        let row = connection.query_one("SELECT (SELECT count(*) FROM actor_private_events WHERE event_id=$1),(SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=$1),(SELECT count(*) FROM realm_commits WHERE commit_json->>'event_ref'=$1)",&[&id])?;
        ensure!((row.get::<_,i64>(0),row.get::<_,i64>(1),row.get::<_,i64>(2)) == (1,0,0));
        Ok(())
    }).await??;
    ledger.record(
        GROUP,
        "create_available_with_canonical_private_event_without_realm_commit",
    )?;
    let before = f.footprint().await?;
    let replay = submit_actor_private(&f.agent.runtime, &draft.event).await?;
    ensure!(replay.status() == StatusCode::OK && replay.json::<Value>().await? == accepted);
    ensure!(f.footprint().await? == before);
    ledger.record(GROUP, "byte_identical_exact_replay")?;
    let mut payload = serde_json::to_value(&draft.event.payload)?;
    payload["summary"] = json!("another signed proposal for the occupied key");
    let changed = f.resign(&draft.event, payload)?;
    f.refused(
        submit_actor_private(&f.agent.runtime, &changed).await?,
        before,
        "duplicate_conflict",
    )
    .await?;
    ledger.record(GROUP, "same_owner_agent_draft_key_different_event_digest")?;

    // Re-sign an unchanged Event under a new valid proof timestamp. Its content
    // address stays fixed while its canonical signed bytes differ.
    let mut raw = draft.event.clone();
    raw.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        raw,
        arkret_canonical::DigestSuite::Sha256,
    )?;
    let signer = arkret_signatures::Ed25519PayloadSigner::from_did_key_seed(
        f.agent.runtime_key.to_bytes(),
        f.agent.agent_did.clone(),
        f.agent.verification_method.clone(),
    );
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new().with_created_at(
            arkret_canonical::normalize_timestamp_canonical(Utc::now())
                + chrono::Duration::milliseconds(1),
        ),
    )?;
    let changed = authored.into_event();
    ensure!(
        changed.event_id == draft.event.event_id
            && arkret_canonical::canonical_json_bytes(&changed)?
                != arkret_canonical::canonical_json_bytes(&draft.event)?
    );
    let before = f.footprint().await?;
    f.refused(
        submit_actor_private(&f.agent.runtime, &changed).await?,
        before,
        "duplicate_conflict",
    )
    .await?;
    ledger.record(GROUP, "same_event_id_different_bytes")?;

    for (variant, field, value, code) in [
        (
            "wrong_controller_station",
            "/controller_account_id/station_id",
            json!("ak:did_core:web:foreign-station.example"),
            "param_invalid",
        ),
        (
            "recipient_device_not_current",
            "/content_handoff/recipients/0/recipient_device_id",
            json!("ak:device:01904100-0000-7000-8000-000000009999"),
            "param_invalid",
        ),
        (
            "recipient_hpke_key_digest_mismatch",
            "/content_handoff/recipients/0/recipient_hpke_key_digest",
            json!(format!("sha256:{}", "2".repeat(64))),
            "param_invalid",
        ),
    ] {
        let candidate = f.draft(variant, chrono::Duration::hours(1))?;
        let mut payload = serde_json::to_value(&candidate.event.payload)?;
        *payload.pointer_mut(field).context("draft mutation path")? = value;
        let event = f.resign(&candidate.event, payload)?;
        let before = f.footprint().await?;
        f.refused(
            submit_actor_private(&f.agent.runtime, &event).await?,
            before,
            code,
        )
        .await?;
        ledger.record(GROUP, variant)?;
    }
    let candidate = f.draft("expired", chrono::Duration::hours(1))?;
    let mut payload = serde_json::to_value(&candidate.event.payload)?;
    payload["created_at"] = json!(arkret_canonical::format_timestamp_canonical(
        Utc::now() - chrono::Duration::minutes(2)
    ));
    payload["expires_at"] = json!(arkret_canonical::format_timestamp_canonical(
        Utc::now() - chrono::Duration::minutes(1)
    ));
    let event = f.resign(&candidate.event, payload)?;
    let before = f.footprint().await?;
    f.refused(
        submit_actor_private(&f.agent.runtime, &event).await?,
        before,
        "failed_precondition",
    )
    .await?;
    ledger.record(GROUP, "expired_at_admission")?;
    // Keep the selected capability floors of the accepted provision. Removing
    // unrelated mandatory operations would fail issuance before this HTTP gate.
    let issued_scope = &f
        .agent
        .issuer_request
        .as_ref()
        .context("actual Agent issuance request")?
        .requested_scope;
    let limited_operations = issued_scope
        .iter()
        .map(String::as_str)
        .filter(|operation| {
            *operation != ServiceOperationId::SELF_ACTOR_PRIVATE_EVENTS_COMMAND_SUBMIT_V1
        })
        .collect::<Vec<_>>();
    ensure!(limited_operations.len() + 1 == issued_scope.len());
    let (grant, _) = coauth_session_evidence::issue_runtime_session(
        &f.deployment.station,
        f.deployment.coauth.base_url(),
        &f.deployment.coauth.pg.connect_url,
        &f.agent.agent_account.principal_id,
        &f.agent.key_authorization,
        &f.agent.verification_method,
        &f.agent.runtime_key,
        &limited_operations,
    )
    .await?;
    let limited = f.deployment.station.client_with_agent_runtime_grant(
        f.agent.agent_did.as_str(),
        RUNTIME_FRAGMENT,
        grant,
        f.agent.runtime_key.clone(),
    )?;
    let candidate = f.draft("scope-denied", chrono::Duration::hours(1))?;
    let before = f.footprint().await?;
    f.refused(
        submit_actor_private(&limited, &candidate.event).await?,
        before,
        "capability_denied",
    )
    .await?;
    ledger.record(GROUP, "capability_policy_accountability_or_risk_rejection")?;

    f.sql("CREATE FUNCTION cotest_fail_private_draft() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'cotest draft transaction interruption'; END $$; CREATE TRIGGER cotest_fail_private_draft BEFORE INSERT ON actor_private_events FOR EACH ROW WHEN (NEW.kind='ak.agent.draft.propose') EXECUTE FUNCTION cotest_fail_private_draft()").await?;
    let candidate = f.draft("rollback", chrono::Duration::hours(1))?;
    let before = f.footprint().await?;
    let response = submit_actor_private(&f.agent.runtime, &candidate.event).await?;
    let status = response.status();
    let _ = response.bytes().await?;
    let unchanged = f.footprint().await? == before;
    f.sql("DROP TRIGGER cotest_fail_private_draft ON actor_private_events; DROP FUNCTION cotest_fail_private_draft()").await?;
    ensure!(
        status.is_server_error() && unchanged,
        "interrupted private transaction committed effects: {status}"
    );
    f.propose(&candidate).await?;
    ledger.record(GROUP, "transaction_failure_before_commit")?;
    Ok(())
}

async fn read_handoff(f: &Fixture, ledger: &mut Ledger) -> Result<()> {
    const GROUP: &str = "controller_read_and_content_handoff";
    let draft = f.draft("handoff", chrono::Duration::hours(1))?;
    f.propose(&draft).await?;
    let mut after = None;
    let mut found = None;
    for _ in 0..20 {
        let frame = f
            .subscribe(&f.deployment.controller, after.as_deref())
            .await?;
        if let Some(items) = frame
            .pointer("/agent_draft_pending_intents/items")
            .and_then(Value::as_array)
        {
            found = items
                .iter()
                .find(|item| {
                    item.pointer("/value/accepted_event_id") == Some(&json!(draft.event.event_id))
                })
                .cloned();
        }
        if found.is_some() {
            break;
        }
        after = frame["cursor"].as_str().map(str::to_owned);
    }
    let item =
        found.context("controller subscription did not deliver actual pending ciphertext")?;
    ensure!(item["value"]["content_handoff"] == draft.event.payload["content_handoff"]);
    ledger.record(GROUP, "active_controller_device_reads_ciphertext")?;
    let recipient = &item["value"]["content_handoff"]["recipients"][0];
    let mut sealed =
        arkret_canonical::base64url_decode(recipient["enc"].as_str().context("handoff enc")?)?;
    sealed.extend(arkret_canonical::base64url_decode(
        recipient["ciphertext"]
            .as_str()
            .context("handoff ciphertext")?,
    )?);
    let private = f
        .deployment
        .controller
        .principal
        .as_ref()
        .context("controller")?
        .device_hpke_private_key
        .as_ref()
        .context("holder HPKE key")?;
    let decoded: Value = serde_json::from_slice(&open_x25519_chacha20poly1305(
        private,
        &arkret_canonical::base64url_encode(sealed),
        &draft.transcript,
        &draft.transcript,
    )?)?;
    let _: AgentDraftContentHandoffPlaintext = serde_json::from_value(decoded.clone())?;
    ensure!(
        decoded == draft.plaintext
            && arkret_canonical::canonical_sha256(&decoded["content"])?
                == draft.event.payload["content_digest"]
                    .as_str()
                    .context("content digest")?
    );
    ledger.record(GROUP, "controller_decrypts_and_digest_matches")?;
    let frame = f.subscribe(&f.agent.runtime, None).await?;
    ensure!(
        frame.get("agent_draft_pending_intents").is_none(),
        "Agent received holder pending projection"
    );
    ledger.record(GROUP, "agent_attempts_read")?;
    let frame = f.subscribe(&f.other, None).await?;
    ensure!(
        frame
            .pointer("/agent_draft_pending_intents/items")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
    );
    ledger.record(GROUP, "other_account_attempts_read")?;
    let principal = f
        .other
        .principal
        .as_ref()
        .context("foreign Account native Device")?;
    let account = AccountId::new(
        principal.core_id.clone(),
        f.deployment.station.service_id().clone(),
    );
    let join = MembershipPayload::join(
        f.target.clone(),
        ActorId::account(account),
        "reference membership does not disclose private drafts",
    );
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
        f.other
            .submit_event(f.target.as_str(), "ak.member.state", join.to_value()?)
            .await?,
    )?;
    ensure!(matches!(
        outcome,
        AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            ..
        }
    ));
    let frame = f.subscribe(&f.other, None).await?;
    ensure!(
        frame
            .pointer("/agent_draft_pending_intents/items")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
    );
    ledger.record(GROUP, "target_realm_member_attempts_read")?;
    let before = f.footprint().await?;
    let mut bad = serde_json::to_value(&draft.event.payload)?;
    bad["holder_account_secret"] = json!("not-a-real-secret");
    bad["content"] = draft.content.clone();
    let event = f.resign(&draft.event, bad)?;
    f.refused(
        submit_actor_private(&f.agent.runtime, &event).await?,
        before,
        "schema_violation",
    )
    .await?;
    ledger.record(GROUP, "plaintext_or_holder_secret_presented_to_station")?;
    Ok(())
}

async fn holder_consumption(f: &Fixture, ledger: &mut Ledger) -> Result<()> {
    const GROUP: &str = "holder_cas_consumption_and_recovery";
    let draft = f.draft("holder", chrono::Duration::hours(1))?;
    f.propose(&draft).await?;
    let response = f
        .deployment
        .controller
        .get(&format!("/_arkret/self/account-data/{}", draft.key))
        .send()
        .await?;
    let status = response.status();
    let problem: Value = response.json().await?;
    ensure!(
        status == StatusCode::NOT_FOUND
            && problem["current_revision"] == 0
            && problem.get("current_entry").is_none()
    );
    ledger.record(
        GROUP,
        "pending_value_returned_as_account_data_current_value",
    )?;

    let no_source = f.holder_event(&draft, &draft.key, 0, None)?;
    let before = f.footprint().await?;
    f.refused(f.set(&no_source).await?, before, "schema_violation")
        .await?;
    ledger.record(GROUP, "initial_create_missing_source")?;
    for other_key in [
        agent_draft_account_data_key(&f.agent.agent_account.principal_id, "wrong-source-draft")?,
        agent_draft_account_data_key(
            &DidCoreId::new("ak:did_core:web:other-agent.example")?,
            draft.event.payload["draft_id"]
                .as_str()
                .context("draft handle")?,
        )?,
    ] {
        let event = f.holder_event(&draft, &other_key, 0, Some(&draft.event.event_id))?;
        let before = f.footprint().await?;
        f.refused(f.set(&event).await?, before, "failed_precondition")
            .await?;
    }
    let unknown = f.draft("unaccepted-source", chrono::Duration::hours(1))?;
    let event = f.holder_event(&draft, &draft.key, 0, Some(&unknown.event.event_id))?;
    let before = f.footprint().await?;
    f.refused(f.set(&event).await?, before, "failed_precondition")
        .await?;
    let other = f
        .other
        .principal
        .as_ref()
        .context("other holder native Device")?;
    let other_account = AccountId::new(
        other.core_id.clone(),
        f.deployment.station.service_id().clone(),
    );
    let mut other_secret = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(other_secret.as_mut())
        .map_err(|error| anyhow::anyhow!("other holder secret entropy: {error}"))?;
    let valid_holder_event = f.holder_event(&draft, &draft.key, 0, Some(&draft.event.event_id))?;
    let valid_holder_value =
        serde_json::from_value(valid_holder_event.payload["encrypted_payload"].clone())?;
    let holder_plaintext = open_account_data_value(
        &f.account_secret,
        &ActorId::account(f.deployment.account.clone()),
        &draft.key,
        &valid_holder_value,
    )?;
    let encrypted = seal_account_data_value(
        &other_secret,
        &ActorId::account(other_account.clone()),
        &draft.key,
        &holder_plaintext,
    )?;
    let event = actor_private_event(
        arkret_wire::EventKind::AccountDataSet,
        &other_account,
        &other.pcr_realm_id,
        json!({"key":draft.key,"expected_server_revision":0,"source_pending_event_id":draft.event.event_id,"encrypted_payload":encrypted}),
        &DidUrl::new(format!("{}#{}", other.did, other.device_id)).map_err(anyhow::Error::msg)?,
        other.device_signing_key.to_bytes(),
    )?;
    let before = f.footprint().await?;
    let response = f
        .other
        .put(&format!("/_arkret/self/account-data/{}", draft.key))
        .canonical_json(
            &arkret_models_identity::account::AccountDataReplaceRequestBody {
                set_event: arkret_wire::EventAdmissionSubmission::new(event),
            },
        )?
        .send()
        .await?;
    f.refused(response, before, "failed_precondition").await?;
    ledger.record(GROUP, "initial_create_wrong_source_owner_agent_or_draft")?;

    let components = draft.key.split(':').collect::<Vec<_>>();
    ensure!(components.len() == 3);
    let mut trailing = components[2].as_bytes().to_vec();
    let last = trailing.last_mut().context("digest component")?;
    *last = match *last {
        b'A' => b'B',
        b'E' => b'F',
        b'I' => b'J',
        b'M' => b'N',
        b'Q' => b'R',
        b'U' => b'V',
        b'Y' => b'Z',
        b'c' => b'd',
        b'g' => b'h',
        b'k' => b'l',
        b'o' => b'p',
        b's' => b't',
        b'w' => b'x',
        b'0' => b'1',
        b'4' => b'5',
        b'8' => b'9',
        _ => b'B',
    };
    let bad_keys = [
        (
            "padded_key_component",
            format!("{}:{}=:{}", components[0], components[1], components[2]),
        ),
        (
            "wrong_key_component_length",
            format!(
                "{}:{}:{}",
                components[0],
                &components[1][..42],
                components[2]
            ),
        ),
        (
            "noncanonical_key_component_trailing_bits",
            format!(
                "{}:{}:{}",
                components[0],
                components[1],
                String::from_utf8(trailing)?
            ),
        ),
        (
            "wrong_key_prefix_or_extra_separator",
            format!("{}:extra", draft.key),
        ),
        (
            "old_literal_agent_draft_key",
            format!(
                "ak.agent.draft.v1:{}:{}",
                f.agent.agent_account.principal_id,
                draft.event.payload["draft_id"]
                    .as_str()
                    .context("draft handle")?
            ),
        ),
    ];
    for (variant, key) in bad_keys {
        let mut event = f.holder_event(&draft, &draft.key, 0, Some(&draft.event.event_id))?;
        event.payload.insert("key".to_owned(), json!(key));
        crate::harness::refresh_typed_event_proof_with_signing_seed(
            &mut event,
            f.deployment
                .controller
                .principal
                .as_ref()
                .context("holder")?
                .device_signing_key
                .to_bytes(),
        )?;
        let before = f.footprint().await?;
        f.refused(f.set(&event).await?, before, "param_invalid")
            .await?;
        ledger.record(GROUP, variant)?;
    }
    let agent_literal = f.agent.agent_account.principal_id.as_str();
    let draft_literal = draft.event.payload["draft_id"]
        .as_str()
        .context("draft id")?;
    let digest_component = |domain: &str, literal: &str| {
        arkret_canonical::base64url_encode(arkret_canonical::sha256_bytes(
            format!("{domain}\n{literal}").as_bytes(),
        ))
    };
    let wrong_domain_key = format!(
        "ak.agent.draft.v1:{}:{}",
        digest_component("ak.agent-draft.account-data-key.draft-id.v1", agent_literal),
        digest_component("ak.agent-draft.account-data-key.agent-id.v1", draft_literal)
    );
    let event = f.holder_event(&draft, &wrong_domain_key, 0, Some(&draft.event.event_id))?;
    let before = f.footprint().await?;
    f.refused(f.set(&event).await?, before, "failed_precondition")
        .await?;
    ledger.record(GROUP, "wrong_digest_domain")?;
    // A syntactically valid opaque digest never becomes a caller-supplied
    // decoded selector: the Station must bind it to the accepted source row.
    let other_key =
        agent_draft_account_data_key(&f.agent.agent_account.principal_id, "caller-selected-draft")?;
    let event = f.holder_event(&draft, &other_key, 0, Some(&draft.event.event_id))?;
    let before = f.footprint().await?;
    f.refused(f.set(&event).await?, before, "failed_precondition")
        .await?;
    ledger.record(GROUP, "caller_supplied_decoded_selector")?;

    let stale = f.holder_event(&draft, &draft.key, 1, None)?;
    let before = f.footprint().await?;
    f.refused(f.set(&stale).await?, before, "cas_conflict")
        .await?;
    ensure!(f.row(&draft.event).await?["state"] == "available");
    ledger.record(GROUP, "account_data_cas_conflict")?;

    f.sql("CREATE FUNCTION cotest_fail_draft_consume() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'cotest between holder CAS and pending transition'; END $$; CREATE TRIGGER cotest_fail_draft_consume BEFORE UPDATE ON agent_draft_pending_intents FOR EACH ROW WHEN (NEW.state='consumed' AND OLD.state='available') EXECUTE FUNCTION cotest_fail_draft_consume()").await?;
    let consume = f.holder_event(&draft, &draft.key, 0, Some(&draft.event.event_id))?;
    let before = f.footprint().await?;
    let response = f.set(&consume).await?;
    let status = response.status();
    let _ = response.bytes().await?;
    let unchanged = f.footprint().await? == before;
    f.sql("DROP TRIGGER cotest_fail_draft_consume ON agent_draft_pending_intents; DROP FUNCTION cotest_fail_draft_consume()").await?;
    ensure!(
        status.is_server_error() && unchanged,
        "holder interruption was not a complete rollback: {status}"
    );
    ledger.record(GROUP, "failure_between_account_data_and_intent_transition")?;
    let entry = f.accepted_set(&consume, 1).await?;
    let terminal = f.row(&draft.event).await?;
    ensure!(terminal["state"] == "consumed" && terminal["content_handoff"].is_null());
    ensure!(
        terminal["consumption"]["account_data_set_event_id"] == consume.event_id.as_str()
            && terminal["consumption"]["accepted_revision"] == 1
    );
    let envelope = serde_json::from_value(entry["content"].clone())?;
    let plaintext = open_account_data_value(
        &f.account_secret,
        &ActorId::account(f.deployment.account.clone()),
        &draft.key,
        &envelope,
    )?;
    let _: AgentDraftAccountDataValue = serde_json::from_value(plaintext.clone())?;
    ensure!(
        plaintext["content"] == draft.content
            && plaintext["source_pending_event_id"] == draft.event.event_id.as_str()
    );
    ledger.record(GROUP, "initial_create_exact_source")?;
    let expected_key = format!(
        "ak.agent.draft.v1:{}:{}",
        digest_component("ak.agent-draft.account-data-key.agent-id.v1", agent_literal),
        digest_component("ak.agent-draft.account-data-key.draft-id.v1", draft_literal)
    );
    ensure!(
        draft.key == expected_key
            && draft.key.len() == 105
            && entry["account_data_key"] == expected_key
    );
    let fixture = load_fixture_value(FIXTURE)?;
    ensure!(
        agent_draft_account_data_key(
            &DidCoreId::new(
                fixture["key_derivation_kat"]["agent_component"]["canonical_literal"]
                    .as_str()
                    .context("KAT Agent")?
            )?,
            fixture["key_derivation_kat"]["draft_component"]["canonical_literal"]
                .as_str()
                .context("KAT draft")?
        )? == fixture["key_derivation_kat"]["account_data_key"]
            .as_str()
            .context("KAT key")?
    );
    ledger.record(GROUP, "initial_create_canonical_digest_key")?;
    let before = f.footprint().await?;
    ensure!(f.accepted_set(&consume, 1).await? == entry && f.footprint().await? == before);
    ledger.record(GROUP, "uncertain_outcome_exact_retry")?;
    let second = f.holder_event(&draft, &draft.key, 0, Some(&draft.event.event_id))?;
    let before = f.footprint().await?;
    f.refused(f.set(&second).await?, before, "duplicate_conflict")
        .await?;
    ledger.record(GROUP, "second_consumer")?;
    let later = f.holder_event(&draft, &draft.key, 1, None)?;
    f.accepted_set(&later, 2).await?;
    ensure!(f.row(&draft.event).await? == terminal);
    let before = f.footprint().await?;
    ensure!(
        f.accepted_set(&consume, 1).await? == entry
            && f.entry(&draft).await?["revision"] == 2
            && f.footprint().await? == before
    );
    ledger.record(GROUP, "later_account_data_revision")?;

    let before = f.footprint().await?;
    let response = f
        .deployment
        .controller
        .put(&format!("/_arkret/self/account-data/{}", draft.key))
        .canonical_json(
            &arkret_models_identity::account::AccountDataReplaceRequestBody {
                set_event: arkret_wire::EventAdmissionSubmission::new(draft.event.clone()),
            },
        )?
        .send()
        .await?;
    f.refused(response, before, "policy_violation").await?;
    ledger.record(GROUP, "proposal_used_as_account_data_writer")?;
    let before = f.footprint().await?;
    let body = arkret_models_collaboration::authority_commit::SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(draft.event.clone()),
    );
    let response = f
        .agent
        .runtime
        .post("/_arkret/self/events")
        .canonical_json(&body)?
        .send()
        .await?;
    f.refused(response, before, "unsupported_event_kind")
        .await?;
    ledger.record(GROUP, "pending_intent_sent_to_shared_reducer")?;

    let expiring = f.draft("holder-expired", chrono::Duration::seconds(4))?;
    f.propose(&expiring).await?;
    let deadline: chrono::DateTime<Utc> = expiring.event.payload["expires_at"]
        .as_str()
        .context("expiry")?
        .parse()?;
    let delay = (deadline - Utc::now()).to_std().unwrap_or_default() + Duration::from_millis(50);
    tokio::time::sleep(delay).await;
    let event = f.holder_event(&expiring, &expiring.key, 0, Some(&expiring.event.event_id))?;
    let before = f.footprint().await?;
    f.refused(f.set(&event).await?, before, "failed_precondition")
        .await?;
    baseline(f).await?;
    let expired = f.row(&expiring.event).await?;
    ensure!(expired["state"] == "expired" && expired["content_handoff"].is_null());
    ledger.record(GROUP, "initial_create_expired_source")?;
    Ok(())
}

fn pending_item(frame: &Value, event: &Event) -> Option<Value> {
    frame
        .pointer("/agent_draft_pending_intents/items")?
        .as_array()?
        .iter()
        .find(|item| item.pointer("/value/accepted_event_id") == Some(&json!(event.event_id)))
        .map(|item| item["value"].clone())
}

async fn baseline(f: &Fixture) -> Result<Vec<Value>> {
    let mut frames = Vec::new();
    let mut cursor = None;
    for _ in 0..30 {
        let frame = f
            .subscribe(&f.deployment.controller, cursor.as_deref())
            .await?;
        cursor = frame["cursor"].as_str().map(str::to_owned);
        let complete = serde_json::from_value::<AccountSubscribeFrame>(frame.clone())?
            .baseline
            .is_some_and(|segment| {
                segment.completes(AccountBaselineChannel::AgentDraftPendingIntents)
            });
        frames.push(frame);
        if complete {
            return Ok(frames);
        }
    }
    bail!("pending baseline did not complete within its bounded page inventory")
}

async fn projection(f: &Fixture, ledger: &mut Ledger) -> Result<()> {
    const GROUP: &str = "account_subscribe_projection";
    // More than the canonical combined page limit forces actual frozen-cut
    // pagination instead of treating a one-page fixture as paging evidence.
    for index in 0..101 {
        f.propose(&f.draft(&format!("page-{index}"), chrono::Duration::hours(1))?)
            .await?;
    }
    let pages = baseline(f).await?;
    let containers = pages
        .iter()
        .filter_map(|page| page.get("agent_draft_pending_intents"))
        .collect::<Vec<_>>();
    ensure!(
        containers.len() >= 2,
        "pending-intent producer did not exercise a split baseline"
    );
    let first = containers[0];
    let last = containers.last().context("terminal baseline")?;
    ensure!(
        first["mode"] == "baseline"
            && first["page_offset"] == 0
            && first["next_page_offset"].is_u64()
    );
    ensure!(
        last["next_page_offset"].is_null()
            && first["snapshot_cut_position"] == last["snapshot_cut_position"]
    );
    let mut next = 0;
    for container in containers {
        ensure!(
            container["page_offset"] == next
                && container["snapshot_cut_position"] == first["snapshot_cut_position"]
        );
        if let Some(offset) = container["next_page_offset"].as_u64() {
            ensure!(offset > next);
            next = offset;
        }
    }
    let cursor = pages.last().context("baseline cursor")?["cursor"]
        .as_str()
        .context("actual cursor")?;
    let live = f.draft("delta", chrono::Duration::hours(1))?;
    f.propose(&live).await?;
    let available = f.subscribe(&f.deployment.controller, Some(cursor)).await?;
    ensure!(
        available["agent_draft_pending_intents"]["mode"] == "delta"
            && pending_item(&available, &live.event).context("actual available delta")?["state"]
                == "available"
    );
    let set = f.holder_event(&live, &live.key, 0, Some(&live.event.event_id))?;
    f.accepted_set(&set, 1).await?;
    let consumed = f
        .subscribe(
            &f.deployment.controller,
            Some(available["cursor"].as_str().context("available cursor")?),
        )
        .await?;
    let terminal = pending_item(&consumed, &live.event).context("actual consumed delta")?;
    ensure!(terminal["state"] == "consumed" && terminal.get("content_handoff").is_none());
    let expiring = f.draft("projection-expiry", chrono::Duration::seconds(4))?;
    f.propose(&expiring).await?;
    let expiring_live = f
        .subscribe(
            &f.deployment.controller,
            Some(consumed["cursor"].as_str().context("consumed cursor")?),
        )
        .await?;
    ensure!(
        pending_item(&expiring_live, &expiring.event).context("expiring available delta")?["state"]
            == "available"
    );
    let deadline: chrono::DateTime<Utc> = expiring.event.payload["expires_at"]
        .as_str()
        .context("expiry")?
        .parse()?;
    tokio::time::sleep(
        (deadline - Utc::now()).to_std().unwrap_or_default() + Duration::from_millis(50),
    )
    .await;
    let expired = f
        .subscribe(
            &f.deployment.controller,
            Some(expiring_live["cursor"].as_str().context("expiry cursor")?),
        )
        .await?;
    let expired_value = pending_item(&expired, &expiring.event).context("actual expired delta")?;
    ensure!(expired_value["state"] == "expired" && expired_value.get("content_handoff").is_none());
    ensure!(expired_value["expired_at"] == expiring.event.payload["expires_at"]);
    ledger.record(GROUP, "active_controller_device_allowed")?;
    let agent_frame = f.subscribe(&f.agent.runtime, None).await?;
    ensure!(agent_frame.get("agent_draft_pending_intents").is_none());
    ledger.record(GROUP, "agent_session_denied")?;
    for variant in ["foreign_account_denied", "target_realm_member_denied"] {
        let frame = f.subscribe(&f.other, None).await?;
        ensure!(
            frame
                .pointer("/agent_draft_pending_intents/items")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
        );
        ledger.record(GROUP, variant)?;
    }
    let peer = f.deployment.station.signed_peer_get_request(
        &f.deployment.station,
        "/_arkret/self/account/subscribe",
        f.deployment.station.service_id(),
    )?;
    let response = f.deployment.station.http().execute(peer).await?;
    ensure!(response.status() == StatusCode::UNAUTHORIZED);
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(problem.code() == "unauthenticated");
    ledger.record(GROUP, "federation_peer_denied")?;

    let value = pending_item(&available, &live.event).context("available source")?;
    for (variant, field, bad) in [
        (
            "account_data_events_carrier_rejected",
            "account_data",
            json!({"events":[value]}),
        ),
        (
            "station_cas_carrier_rejected",
            "account_data",
            json!({"events":[],"station_cas":{"items":[value]}}),
        ),
        (
            "notification_carrier_rejected",
            "notifications",
            json!({"items":[value]}),
        ),
        (
            "to_device_carrier_rejected",
            "to_device",
            json!({"deliveries":[value]}),
        ),
    ] {
        let mut frame = json!({"kind":"delta","cursor":available["cursor"]});
        frame[field] = bad;
        let parsed = serde_json::from_value::<
            arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
        >(frame);
        ensure!(
            parsed.is_err() || parsed.is_ok_and(|frame| frame.validate().is_err()),
            "{variant}: the production SDK accepted pending intent under another carrier"
        );
        ledger.record(GROUP, variant)?;
    }
    let rebuilt = baseline(f).await?;
    let output = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("artifacts/2345c")
        .join(format!("draft-projection-{}", unique_uuid7()));
    std::fs::create_dir_all(&output)?;
    let input = json!({"entrypoint":ENTRYPOINT,"baseline":pages,"available":available,"consumed":consumed,
        "expiring_live":expiring_live,"expired":expired,"rebuilt":rebuilt,
        "consumed_event_id":live.event.event_id,"expired_event_id":expiring.event.event_id});
    std::fs::write(
        output.join("input.json"),
        serde_json::to_vec_pretty(&input)?,
    )?;
    let result_path = output.join("result.json");
    let input_path = output.join("input.json");
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("workspace")?
        .join("inkson");
    let log_path = output.join("consumer.log");
    let metadata_path = output.join("consumer-metadata.json");
    tokio::task::spawn_blocking(move || -> Result<()> {
        let metadata = std::process::Command::new("cargo")
            .current_dir(&repo)
            .args(["metadata", "--format-version", "1", "--no-deps"])
            .output()?;
        ensure!(metadata.status.success(), "Inkson consumer metadata failed");
        std::fs::write(metadata_path, &metadata.stdout)?;
        let log = std::fs::File::create(log_path)?;
        let status = std::process::Command::new("cargo")
            .current_dir(repo)
            .args([
                "test",
                "--locked",
                "--lib",
                "pending_intent_production_projection_evidence",
                "--",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("COTEST_DRAFT_PROJECTION_INPUT", input_path)
            .env("COTEST_DRAFT_PROJECTION_RESULT", &result_path)
            .stdout(log.try_clone()?)
            .stderr(log)
            .status()?;
        ensure!(
            status.success(),
            "native Inkson pending-intent consumer failed; preserve consumer.log"
        );
        Ok(())
    })
    .await??;
    let result: Value = serde_json::from_slice(&std::fs::read(output.join("result.json"))?)?;
    ensure!(
        result["entrypoint"] == ENTRYPOINT
            && result["input_digest"]
                == arkret_canonical::sha256_digest(std::fs::read(output.join("input.json"))?)
    );
    let actual = result["verified_variants"]
        .as_array()
        .context("consumer variant results")?
        .iter()
        .map(|value| value.as_str().context("consumer variant id"))
        .collect::<Result<BTreeSet<_>>>()?;
    let reviewed = [
        "initial_baseline_first_page_available",
        "initial_baseline_terminal_page_completed",
        "cursor_delta_available_upsert",
        "cursor_delta_consumed_redacted_upsert",
        "cursor_delta_expired_redacted_upsert",
        "terminal_metadata_retention_removal",
        "stale_available_after_terminal",
        "resync_rebuilds_only_pending_intent_channel",
    ];
    ensure!(
        actual == reviewed.into_iter().collect(),
        "native consumer evidence differs from reviewed obligations"
    );
    for variant in reviewed {
        ledger.record(GROUP, variant)?;
    }
    println!(
        "[draft-client-evidence] {}",
        json!({"directory":output,"input_digest":result["input_digest"],"variants":actual.len()})
    );
    Ok(())
}

async fn expiry_retention(f: &Fixture, ledger: &mut Ledger) -> Result<()> {
    const GROUP: &str = "expiry_and_retention";
    let available = f.draft("retention-available", chrono::Duration::seconds(5))?;
    let consumed = f.draft("retention-consumed", chrono::Duration::seconds(5))?;
    f.propose(&available).await?;
    f.propose(&consumed).await?;
    let set = f.holder_event(&consumed, &consumed.key, 0, Some(&consumed.event.event_id))?;
    f.accepted_set(&set, 1).await?;
    let consumed_before = f.row(&consumed.event).await?;
    let deadline: chrono::DateTime<Utc> = consumed.event.payload["expires_at"]
        .as_str()
        .context("retention deadline")?
        .parse()?;
    tokio::time::sleep(
        (deadline - Utc::now()).to_std().unwrap_or_default() + Duration::from_millis(50),
    )
    .await;
    baseline(f).await?;
    let expired = f.row(&available.event).await?;
    ensure!(expired["state"] == "expired" && expired["content_handoff"].is_null());
    ensure!(
        expired["expired_at"]
            .as_str()
            .context("expired durable time")?
            .parse::<chrono::DateTime<Utc>>()?
            == available.event.payload["expires_at"]
                .as_str()
                .context("signed expiration")?
                .parse::<chrono::DateTime<Utc>>()?
    );
    let before = f.footprint().await?;
    baseline(f).await?;
    ensure!(f.row(&available.event).await? == expired && f.footprint().await? == before);
    ledger.record(GROUP, "available_reaches_expiry")?;
    ensure!(
        f.row(&consumed.event).await? == consumed_before && consumed_before["state"] == "consumed"
    );
    ledger.record(GROUP, "consumed_reaches_expiry")?;
    for (draft, row) in [(&available, &expired), (&consumed, &consumed_before)] {
        ensure!(
            row["content_handoff"].is_null()
                && row["accepted_event_id"] == draft.event.event_id.as_str()
                && row["canonical_event_digest"]
                    == arkret_canonical::canonical_sha256(&draft.event)?
                && row["content_digest"] == draft.event.payload["content_digest"]
                && row["draft_id"] == draft.event.payload["draft_id"]
        );
    }
    ledger.record(GROUP, "terminal_ciphertext_gc")?;
    for draft in [&available, &consumed] {
        let mut payload = serde_json::to_value(&draft.event.payload)?;
        payload["summary"] = json!("different proposal after terminal ciphertext disposal");
        payload["expires_at"] = json!(arkret_canonical::format_timestamp_canonical(
            Utc::now() + chrono::Duration::hours(1)
        ));
        let event = f.resign(&draft.event, payload)?;
        let before = f.footprint().await?;
        f.refused(
            submit_actor_private(&f.agent.runtime, &event).await?,
            before,
            "duplicate_conflict",
        )
        .await?;
    }
    ledger.record(GROUP, "different_proposal_after_gc")?;
    Ok(())
}

pub async fn run() -> Result<SuiteExecutionResult> {
    let fixture = crate::harness::heap_future(Fixture::establish).await?;
    let mut ledger = Ledger::default();
    crate::harness::heap_future(|| create_replay_conflict(&fixture, &mut ledger)).await?;
    crate::harness::heap_future(|| read_handoff(&fixture, &mut ledger)).await?;
    crate::harness::heap_future(|| holder_consumption(&fixture, &mut ledger)).await?;
    crate::harness::heap_future(|| expiry_retention(&fixture, &mut ledger)).await?;
    crate::harness::heap_future(|| projection(&fixture, &mut ledger)).await?;
    ledger.finish()
}

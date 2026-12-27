//! Production observations for the Agent PCR forward-declaration boundary.

use arkret_models_collaboration::agent_operations::AgentPage;
use serde_json::Value;

use super::*;
use crate::conformance::{CaseExecutionResult, SuiteExecutionResult};
use crate::harness::CanonicalJsonBody;
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows_with_agent_stores;

pub(crate) struct ProvisionEvidence {
    pub(super) key: IdempotencyKey,
    database_url: String,
    forward_assertions: usize,
    negative_assertions: usize,
    collision_assertions: usize,
    batch_assertions: usize,
    genesis_cut: Option<Value>,
    lost_reply: Option<(Value, Value)>,
    scope_matrix: bool,
    scope_assertions: usize,
}

impl ProvisionEvidence {
    pub(super) async fn reject_wrong_station(
        &mut self,
        controller: &TestActorClient,
        request: &AgentProvisionRequestBody,
    ) -> Result<()> {
        let mut wrong = request.clone();
        let principal = controller
            .principal
            .as_ref()
            .context("controller principal")?;
        let ActorId::Account { account_id } = wrong
            .genesis_event
            .event
            .executed_by
            .as_mut()
            .context("Agent genesis lacks controller")?
        else {
            bail!("Agent genesis controller is not an account")
        };
        account_id.station_id = principal.core_id.clone();
        crate::harness::refresh_typed_event_proof_with_signing_seed(
            &mut wrong.genesis_event.event,
            principal.device_signing_key.to_bytes(),
        )?;
        let before = self.snapshot().await?;
        crate::harness::expect_api_error(
            controller
                .post("/_arkret/self/agents")
                .header("Idempotency-Key", unique_uuid7())
                .canonical_json(&wrong)?,
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
        )
        .await?;
        ensure!(
            self.snapshot().await? == before,
            "foreign controller Station genesis wrote accepting state"
        );
        self.forward_assertions += 2;
        Ok(())
    }
    pub(super) fn key_scope(&self, ceiling: &AgentKeyScope) -> AgentKeyScope {
        let mut scope = ceiling.clone();
        if self.scope_matrix {
            scope.actions.retain(|action| {
                action != ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_SEND_V1
            });
            scope.resources.retain(|resource| {
                resource.operation.as_deref()
                    != Some(ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_SEND_V1)
            });
        }
        scope
    }

    // Retain the original endpoint certificate while changing the proposed
    // scope. These refusals prove transcript binding, not a birth scope ceiling.
    pub(super) async fn reject_certified_scope_substitution(
        &mut self,
        controller: &TestActorClient,
        original: &Event,
        claim: &arkret_wire::AgentRuntimeKeyClaim,
        authorization: &AgentKeyAuthorizePayload,
        method: &DidUrl,
        seed: [u8; 32],
    ) -> Result<()> {
        if !self.scope_matrix {
            return Ok(());
        }
        for label in [
            "wider_action",
            "outside_content_resource",
            "omitted_mandatory_constraint",
        ] {
            let mut payload = authorization.clone();
            match label {
                "wider_action" => payload.agent_key_scope.actions.push("ak.event.read".to_owned()),
                "outside_content_resource" => payload.agent_key_scope.resources.push(serde_json::from_value(json!({
                    "kind":"realm", "realm_id":RealmId::from_event_id(&EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[12;32]))
                }))?),
                _ => payload.agent_key_scope.constraints.make_present().clear(),
            }
            let event = sign(
                arkret_event_draft::build_agent_key_authorize_intent(
                    &payload,
                    original.scope_ref.clone(),
                    original.actor_id.clone(),
                    original
                        .executed_by
                        .clone()
                        .context("controller execution missing")?,
                    original.require_realm_id()?.event_id(),
                    arkret_canonical::Timestamp::now(),
                )?
                .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
                method,
                seed,
            )?;
            let rejected = arkret_wire::EventAdmissionSubmission::with_agent_runtime_key_claim(
                event,
                claim.clone(),
            );
            let before = self.snapshot().await?;
            let response = controller
                .post("/_arkret/self/events")
                .canonical_json(&rejected)?
                .send()
                .await?;
            let status = response.status();
            let problem: arkret_wire::Problem = response.json().await?;
            ensure!(
                status.is_client_error() && problem.error_code().is_some(),
                "{label} bypassed direct key authorize admission gate: {}: {}",
                problem.code(),
                problem.detail
            );
            ensure!(
                self.snapshot().await? == before,
                "{label} changed accepting or Agent state"
            );
            println!(
                "[agent-provision-scope] direct_key_authorize_rejected={label}:{} full_footprint_unchanged=1",
                problem.code()
            );
            self.scope_assertions += 2;
        }
        Ok(())
    }

    pub(super) fn accepted_key_scope(
        &mut self,
        payload: &AgentKeyAuthorizePayload,
        ceiling: &AgentKeyScope,
    ) -> Result<()> {
        if self.scope_matrix {
            ensure!(
                payload.agent_key_scope == self.key_scope(ceiling)
                    && payload.agent_key_scope.actions.len() < ceiling.actions.len()
                    && payload.agent_key_scope.resources.len() < ceiling.resources.len()
                    && payload.agent_key_scope.constraints == ceiling.constraints,
                "accepted runtime key did not preserve its signed scope"
            );
            self.scope_assertions += 1;
        }
        Ok(())
    }
    pub(super) async fn reject_proof_substitutes(
        &mut self,
        server: &ArkretServer,
        controller: &TestActorClient,
        body: &AgentProvisionRequestBody,
    ) -> Result<()> {
        // Keep the declaration and Agent root proof intact. The second Event
        // must have the right method and content but the wrong signing key.
        let mut bad = body.clone();
        let mut genesis = bad.genesis_event.event.clone();
        let method = genesis
            .producer_proof
            .take()
            .context("missing genesis signature")?
            .verification_method;
        bad.genesis_event.event = sign(
            arkret_wire::AuthoredEvent::from_verified_with_digest_suite(
                genesis,
                arkret_canonical::DigestSuite::Sha256,
            )?,
            &method,
            server.federation_signing_key()?.to_bytes(),
        )?;
        bad.validate()?;
        arkret_signatures::agent::verify_agent_provision(&bad)?;
        ensure!(
            bad.provision_event == body.provision_event
                && bad.genesis_event.event.event_id == body.genesis_event.event.event_id
                && bad.genesis_event.event.producer_proof
                    != body.genesis_event.event.producer_proof
        );
        let before = self.snapshot().await?;
        crate::harness::expect_api_error(
            controller
                .post("/_arkret/self/agents")
                .header("Idempotency-Key", self.key.as_str())
                .canonical_json(&bad)?,
            StatusCode::UNAUTHORIZED,
            "signature_invalid",
        )
        .await?;
        ensure!(
            self.snapshot().await? == before,
            "invalid second signature committed partial birth"
        );
        self.invisible(controller, body.agent_id()?).await?;
        self.forward_assertions += 3;
        let original = body;
        // The initial commitment is authenticated by the Agent genesis and
        // cannot be repaired by consulting the controller's private PCR.
        for replacement in [None, Some(json!(format!("sha256:{}", "5".repeat(64))))] {
            let mut request = serde_json::to_value(original)?;
            let assertion = request["genesis_event"]["event"]["payload"]["birth_anchor_assertion"]
                .as_object_mut()
                .context("Agent birth assertion")?;
            let initial = assertion
                .remove("requested_scope_digest")
                .context("initial Agent scope commitment")?;
            if let Some(value) = replacement {
                ensure!(value != initial);
                assertion.insert("requested_scope_digest".to_owned(), value);
            }
            let before = self.snapshot().await?;
            let response = controller
                .post("/_arkret/self/agents")
                .header("Idempotency-Key", unique_uuid7())
                .canonical_json(&request)?
                .send()
                .await?;
            ensure!(
                response.status().is_client_error(),
                "Agent birth accepted an absent or modified scope commitment"
            );
            ensure!(
                self.snapshot().await? == before,
                "Agent birth rejection changed accepting state"
            );
        }
        let mut unsigned = original.provision_event.event.clone();
        unsigned.producer_proof = None;
        let service_signed = sign(
            arkret_wire::AuthoredEvent::from_verified_with_digest_suite(
                unsigned,
                arkret_canonical::DigestSuite::Sha256,
            )?,
            &DidUrl::new(format!("{}#federation-fanout-key", server.service_did()))
                .map_err(anyhow::Error::msg)?,
            server.federation_signing_key()?.to_bytes(),
        )?;
        let proof = service_signed
            .producer_proof
            .as_ref()
            .context("service signature absent")?;
        arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
            proof,
            &arkret_signatures::EventProofBuilder::new().envelope_bytes(&service_signed)?,
            &service_signed.actor_id,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: server
                    .federation_signing_key()?
                    .verifying_key()
                    .as_bytes()
                    .to_vec(),
            },
            arkret_canonical::DigestSuite::Sha256,
        )?;
        let mut aliased = original.provision_event.event.clone();
        let controller_method = aliased
            .producer_proof
            .as_ref()
            .context("controller proof absent")?
            .verification_method
            .clone();
        aliased.producer_proof = None;
        let aliased = sign(
            arkret_wire::AuthoredEvent::from_verified_with_digest_suite(
                aliased,
                arkret_canonical::DigestSuite::Sha256,
            )?,
            &controller_method,
            server.federation_signing_key()?.to_bytes(),
        )?;
        for (label, event, expected) in [
            ("real_service_method", service_signed, "signature_invalid"),
            (
                "service_key_under_controller_method",
                aliased,
                "signature_invalid",
            ),
            (
                "dev_proof",
                {
                    let mut event = original.provision_event.event.clone();
                    let proof = event
                        .producer_proof
                        .as_mut()
                        .context("controller proof absent")?;
                    proof.signature = None;
                    proof.signature = Some("dev-proof".to_owned());
                    event
                },
                "schema_violation",
            ),
        ] {
            let mut request = original.clone();
            request.provision_event = arkret_wire::EventAdmissionSubmission::new(event);
            let before = self.snapshot().await?;
            let response = controller
                .post("/_arkret/self/agents")
                .header("Idempotency-Key", unique_uuid7())
                .canonical_json(&request)?
                .send()
                .await?;
            ensure!(
                !response.status().is_success(),
                "provision accepted {label}"
            );
            let problem: arkret_wire::Problem = response.json().await?;
            ensure!(
                problem.code() == expected,
                "{label} reached the wrong refusal: {}: {}",
                problem.code(),
                problem.detail
            );
            ensure!(
                self.snapshot().await? == before,
                "refused provision proof substitute changed accepting state"
            );
            self.forward_assertions += 2;
        }
        Ok(())
    }
    pub(super) async fn snapshot(&self) -> Result<Value> {
        acceptance_rows_with_agent_stores(&self.database_url, true).await
    }

    pub(super) async fn prepare_zero_writes(&mut self, before: Value) -> Result<()> {
        ensure!(
            self.snapshot().await? == before,
            "prepare wrote accepted facts, Agent projections or grant state"
        );
        self.forward_assertions += 1;
        Ok(())
    }

    async fn execute_owned_sql(&self, sql: &'static str) -> Result<()> {
        let url = self.database_url.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            postgres::Client::connect(&url, postgres::NoTls)?.batch_execute(sql)?;
            Ok(())
        })
        .await?
    }

    pub(super) async fn late_projection_fault(
        &mut self,
        controller: &TestActorClient,
        body: &AgentProvisionRequestBody,
    ) -> Result<()> {
        let bytes = arkret_canonical::canonical_json_bytes(body)?;
        let before = self.snapshot().await?;
        self.execute_owned_sql("CREATE FUNCTION agent_provision_projection_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'owned Agent provision final projection fault'; END $$; CREATE TRIGGER agent_provision_projection_fault BEFORE INSERT OR UPDATE ON agent_principals FOR EACH ROW EXECUTE FUNCTION agent_provision_projection_fault()").await?;
        let failed = controller
            .post("/_arkret/self/agents")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("Idempotency-Key", self.key.as_str())
            .body(bytes)
            .send()
            .await;
        // Remove the owned fault even when transport fails; the next call uses
        // the same frozen SDK request and must reach the original transaction.
        self.execute_owned_sql("DROP TRIGGER agent_provision_projection_fault ON agent_principals; DROP FUNCTION agent_provision_projection_fault()").await?;
        let failed = failed?;
        ensure!(
            failed.status() == StatusCode::INTERNAL_SERVER_ERROR,
            "final provision projection fault did not reach the writer: {}",
            failed.status()
        );
        ensure!(
            self.snapshot().await? == before,
            "final provision projection fault changed accepted/Agent state"
        );
        self.forward_assertions += 2;

        // Model loss after the server has committed. Never read the response
        // body. The next request can recover solely from the frozen originals.
        let unread = controller
            .post("/_arkret/self/agents")
            .header("Idempotency-Key", self.key.as_str())
            .canonical_json(body)?
            .send()
            .await?;
        ensure!(
            unread.status() == StatusCode::OK,
            "first provision failed: {}",
            unread.status()
        );
        drop(unread);
        let url = self.database_url.clone();
        let key = self.key.as_str().to_owned();
        let first:Value=tokio::task::spawn_blocking(move || -> Result<Value> {
            let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
            let row=db.query_one("SELECT response_body FROM idempotency_keys WHERE idempotency_key=$1 AND response_status=200", &[&key])?;
            Ok(row.get(0))
        }).await??;
        let receipt: AgentProvisionResponseBody = serde_json::from_value(first.clone())?;
        receipt.validate_for_request(body)?;
        let accepted = self.snapshot().await?;
        ensure!(
            first.get("status").is_none(),
            "unexpected intermediate provision receipt"
        );
        Self::assert_atomic_birth(&before, &accepted, body)?;
        self.lost_reply = Some((first, accepted));
        self.forward_assertions += 3;
        Ok(())
    }

    /// Read both accepted entries from one actual PostgreSQL snapshot.
    fn assert_atomic_birth(
        before: &Value,
        after: &Value,
        body: &AgentProvisionRequestBody,
    ) -> Result<()> {
        let rows = |doc: &Value, name: &str| -> Result<usize> {
            Ok(doc[name]
                .as_array()
                .with_context(|| format!("no snapshot for {name}"))?
                .len())
        };
        for (table, delta) in [
            ("canonical_events", 2),
            ("stream_commits", 2),
            ("agent_principals", 1),
            ("agent_status_current_states", 1),
            ("agent_provisioning_current_states", 1),
            ("agent_selector_claim_current_states", 1),
            ("agent_pcr_genesis_declaration_current_states", 1),
        ] {
            ensure!(
                rows(after, table)? == rows(before, table)? + delta,
                "partial or duplicated Agent admission in {table}"
            );
        }
        let commits = after["stream_commits"]
            .as_array()
            .context("no StreamCommits")?;
        for event in [&body.provision_event.event, &body.genesis_event.event] {
            let mut matches = commits
                .iter()
                .filter(|row| row["commit_json"]["event_id"] == event.event_id.as_str());
            let row = matches.next().context("missing Agent birth commit")?;
            let commit: arkret_wire::StreamCommit =
                serde_json::from_value(row["commit_json"].clone())?;
            commit.validate_content_address()?;
            ensure!(
                matches.next().is_none() && commit.realm_id() == Some(&event.require_realm_id()?),
                "birth Event must be committed once in its own stream"
            );
        }
        Ok(())
    }

    async fn invisible(&mut self, controller: &TestActorClient, agent: &DidCoreId) -> Result<()> {
        let list: AgentPage = serde_json::from_value(
            expect_json(controller.get("/_arkret/self/agents"), StatusCode::OK).await?,
        )?;
        ensure!(
            list.agents.iter().all(|entry| entry.agent_id != *agent),
            "unfinished provision leaked into the Agent list"
        );
        let response = controller
            .get(&format!("/_arkret/self/agents/{agent}"))
            .send()
            .await?;
        ensure!(
            response.status() == StatusCode::NOT_FOUND,
            "unfinished provision leaked into the Agent resource"
        );
        self.forward_assertions += 2;
        Ok(())
    }

    async fn state(&self, realm: &RealmId, agent: &DidCoreId) -> Result<Option<Value>> {
        let url = self.database_url.clone();
        let realm = realm.to_string();
        let agent = agent.to_string();
        tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            Ok(db.query_opt("SELECT value FROM agent_status_current_states WHERE realm_id=$1 AND agent_id=$2",
                &[&realm, &agent])?.map(|row| row.get(0)))
        }).await?
    }

    async fn genesis_cut(&self, realm: &RealmId) -> Result<Value> {
        let url = self.database_url.clone();
        let realm = realm.to_string();
        tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            Ok(db.query_one("SELECT jsonb_build_object('status', (SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.current_key),'[]'::jsonb) FROM agent_status_current_states s WHERE realm_id=$1), 'events', (SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY e.id),'[]'::jsonb) FROM canonical_events e WHERE realm_id=$1), 'commits', (SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY c.stream_position),'[]'::jsonb) FROM stream_commits c WHERE realm_id=$1))", &[&realm])?.get(0))
        }).await?
    }

    pub(super) async fn prepared(
        &mut self,
        controller: &TestActorClient,
        prepared: &AgentProvisionRequestBody,
        genesis: &Event,
    ) -> Result<()> {
        ensure!(
            prepared.principal_control_realm_id() == genesis.require_realm_id()?
                && prepared.genesis_event.event == *genesis,
            "provision did not freeze the content-bound genesis"
        );
        ensure!(
            genesis.require_realm_id().expect("Realm event")
                == RealmId::from_event_id(&genesis.event_id)
                && genesis.semantic_refs.is_empty(),
            "genesis is not independent and content-bound"
        );
        genesis.verify_event_id_matches_content_with_digest_suite(
            arkret_canonical::DigestSuite::Sha256,
        )?;
        self.forward_assertions += 3;
        use arkret_identity::DidResolver as _;
        let public = serde_json::to_value(
            arkret_identity::DidKeyResolver::new()
                .resolve_did(&Did::new(prepared.did.as_str())?)?
                .document,
        )?;
        ensure!(
            public
                .get("service")
                .and_then(Value::as_array)
                .is_none_or(|services| services
                    .iter()
                    .all(|service| service["type"] != "ArkretPrincipalControlRealm")),
            "accepted inception published a future Agent PCR service"
        );
        self.forward_assertions += 1;
        self.invisible(controller, prepared.agent_id()?).await?;

        let before = self.snapshot().await?;
        let problem = crate::harness::expect_api_error(
            controller
                .post("/_arkret/self/events")
                .json(&arkret_wire::EventAdmissionSubmission::new(genesis.clone())),
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
        )
        .await?;
        ensure!(
            problem.status == 422,
            "standalone genesis bypassed joint admission"
        );
        ensure!(
            self.snapshot().await? == before,
            "undeclared Agent genesis wrote durable state"
        );
        ensure!(
            self.state(
                &genesis.require_realm_id().expect("Realm event"),
                prepared.agent_id()?
            )
            .await?
            .is_none(),
            "undeclared genesis materialized lifecycle state"
        );
        self.negative_assertions += 4;
        crate::harness::expect_api_error(
            controller
                .post("/_arkret/self/events")
                .canonical_json(&prepared.provision_event)?,
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
        )
        .await?;
        ensure!(
            self.snapshot().await? == before,
            "single declaration wrote durable state"
        );
        self.negative_assertions += 2;
        // Both Events are valid, independently frozen identities. The negative
        // is the unregistered carrier, never a fabricated digest failure.
        genesis.verify_event_id_matches_content_with_digest_suite(
            arkret_canonical::DigestSuite::Sha256,
        )?;
        prepared
            .provision_event
            .event
            .verify_event_id_matches_content_with_digest_suite(
                arkret_canonical::DigestSuite::Sha256,
            )?;
        let batch = serde_json::json!({
            "events": [
                prepared.provision_event,
                prepared.genesis_event,
            ],
        });
        let before = self.snapshot().await?;
        crate::harness::expect_api_error(
            controller
                .post("/_arkret/self/events")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(arkret_canonical::canonical_json_bytes(&batch)?),
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
        )
        .await?;
        ensure!(
            self.snapshot().await? == before,
            "unsupported Agent batch carrier changed complete accepted/Agent state"
        );
        self.batch_assertions += 3;
        Ok(())
    }

    pub(super) async fn declared(
        &mut self,
        server: &ArkretServer,
        controller: &TestActorClient,
        body: &AgentProvisionRequestBody,
        outcome: &AgentProvisionResponseBody,
        genesis: &Event,
        provision_event: &Event,
    ) -> Result<()> {
        let (first, accepted) = self
            .lost_reply
            .take()
            .context("missing first accepted outcome")?;
        ensure!(
            serde_json::to_value(outcome)? == first && self.snapshot().await? == accepted,
            "lost receipt retry did not recover the original two-stream result"
        );
        self.forward_assertions += 2;
        ensure!(
            outcome.principal_control_realm_id == genesis.require_realm_id().expect("Realm event")
                && provision_event.payload["principal_control_realm_id"]
                    == genesis.require_realm_id().expect("Realm event").as_str(),
            "accepted provision does not declare the exact frozen genesis"
        );
        ensure!(
            outcome.agent_account_id.principal_id == outcome.agent_id,
            "provision returned an account for a different Agent"
        );
        self.forward_assertions += 2;
        ensure!(
            outcome.agent_account_id.station_id == *server.service_id(),
            "wrong owning Station"
        );
        let url = self.database_url.clone();
        let realm = genesis.require_realm_id().expect("Realm event").to_string();
        let (agent_id, event_ref): (String, String) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            let row = db.query_one("SELECT d.value->>'agent_id',c.commit_json->>'event_id' FROM agent_pcr_genesis_declaration_current_states d JOIN stream_commits c ON c.commit_id=d.current_commit_id WHERE d.principal_control_realm_id=$1", &[&realm])?;
            Ok((row.get(0), row.get(1)))
        }).await??;
        ensure!(
            agent_id == outcome.agent_id.as_str() && event_ref == provision_event.event_id.as_str(),
            "genesis declaration does not belong to the accepted provision Event"
        );
        self.forward_assertions += 2;

        let original = body;
        ensure!(
            original.provision_event.approval_signatures.is_none()
                && original.provision_event.event.producer_proof.is_some()
                && !original.provision_event.event.payload.contains_key("proof")
                && !original
                    .provision_event
                    .event
                    .payload
                    .contains_key("proofs"),
            "provision is not one SDK Event with only its producer signature"
        );
        let controller_realm = original
            .provision_event
            .event
            .require_realm_id()?
            .to_string();
        let agent = original.agent_id()?.to_string();
        let event_id = original.provision_event.event.event_id.to_string();
        let url = self.database_url.clone();
        let projections: bool = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url,postgres::NoTls)?;
            Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM agent_provisioning_current_states p JOIN identity_accountability_current_states a ON a.realm_id=p.realm_id AND a.subject_id=p.agent_id AND a.current_commit_id=p.current_commit_id JOIN agent_selector_claim_current_states s ON s.realm_id=p.realm_id AND s.current_commit_id=p.current_commit_id JOIN agent_pcr_genesis_declaration_current_states d ON d.realm_id=p.realm_id AND d.current_commit_id=p.current_commit_id JOIN stream_commits c ON c.commit_id=p.current_commit_id WHERE p.realm_id=$1 AND p.agent_id=$2 AND c.commit_json->>'event_id'=$3)",&[&controller_realm,&agent,&event_id])?.get(0))
        }).await??;
        ensure!(
            projections,
            "four provision projections do not share the original accepted Event and Commit"
        );
        self.forward_assertions += 2;
        let mut changed = original.clone();
        // Retain the known Event identity and alter its proof bytes. Replays
        // must conflict rather than treating a different envelope as a retry.
        let proof = changed
            .provision_event
            .event
            .producer_proof
            .as_mut()
            .context("controller provision has no producer proof")?;
        proof.signature = Some(arkret_canonical::base64url_encode([0u8; 64]));
        let before = self.snapshot().await?;
        crate::harness::expect_api_error(
            controller
                .post("/_arkret/self/agents")
                .header("Idempotency-Key", self.key.as_str())
                .json(&changed),
            StatusCode::CONFLICT,
            "duplicate_conflict",
        )
        .await?;
        ensure!(
            self.snapshot().await? == before,
            "same provision Event identity with different bytes changed accepted state"
        );
        self.forward_assertions += 2;
        self.reject_second_pcr_claim(server, controller, original, provision_event)
            .await?;

        // Reopen the original serialized intent before recovery. The retry
        // cannot mint replacement Event ids, proofs or allocation bindings.
        let frozen = arkret_canonical::canonical_json_bytes(body)?;
        let journal = tempfile::NamedTempFile::new()?;
        std::fs::write(journal.path(), &frozen)?;
        journal.as_file().sync_all()?;
        let recovered: AgentProvisionRequestBody =
            serde_json::from_slice(&std::fs::read(journal.path())?)?;
        ensure!(arkret_canonical::canonical_json_bytes(&recovered)? == frozen);
        let before = self.snapshot().await?;
        let replay = provision(controller, &recovered, &self.key, StatusCode::OK).await?;
        ensure!(
            serde_json::to_value(replay)? == serde_json::to_value(outcome)?,
            "provision replay changed its first outcome"
        );
        ensure!(
            self.snapshot().await? == before,
            "provision replay added durable accepting effects"
        );
        self.forward_assertions += 3;
        Ok(())
    }

    /// A second valid declaration can name exactly the same frozen genesis
    /// with a different selector. No birth assertion or genesis bytes change.
    fn new_declaration(
        controller: &TestActorClient,
        original: &AgentProvisionRequestBody,
        slug: &str,
    ) -> Result<AgentProvisionRequestBody> {
        let principal = controller
            .principal
            .as_ref()
            .context("missing controller")?;
        let method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
            .map_err(anyhow::Error::msg)?;
        let owner = original
            .provision_event
            .event
            .actor_id
            .as_account_id()
            .context("missing controller account")?;
        let agent = original.agent_id()?;
        let digest = arkret_signatures::agent::agent_requested_scope_digest(
            agent,
            &owner.principal_id,
            &original.requested_scope,
        )?;
        let event = sign(
            arkret_event_draft::bootstrap::build_agent_provision_intent(
                &owner.principal_id,
                &principal.pcr_realm_id,
                agent,
                &original.principal_control_realm_id(),
                slug,
                &digest,
                arkret_models_identity::handle::HandleVisibility::Private,
                None,
                arkret_event_draft::bootstrap::AgentProvisionIntentOptions {
                    controller_station_id: owner.station_id.clone(),
                    created_at: arkret_canonical::Timestamp::now(),
                },
            )?,
            &method,
            principal.device_signing_key.to_bytes(),
        )?;
        let mut alternate = original.clone();
        alternate.slug = slug.to_owned();
        alternate.provision_event = arkret_wire::EventAdmissionSubmission::new(event);
        alternate.validate()?;
        ensure!(
            alternate.provision_event.event.event_id != original.provision_event.event.event_id
        );
        Ok(alternate)
    }

    async fn concurrent_claims(
        &mut self,
        server: &ArkretServer,
        controller: &TestActorClient,
        account: &AccountId,
        scope: &AgentKeyScope,
    ) -> Result<()> {
        for shared_pcr in [false, true] {
            let slug = if shared_pcr {
                "genesis-first-claim"
            } else {
                "shared-agent-selector"
            };
            let left = owned_agent_request(server, controller, account, slug, scope)?;
            let right = if shared_pcr {
                Self::new_declaration(controller, &left, "genesis-other-claim")?
            } else {
                owned_agent_request(server, controller, account, slug, scope)?
            };
            ensure!(
                (left.principal_control_realm_id() == right.principal_control_realm_id())
                    == shared_pcr
                    && (left.agent_id()? == right.agent_id()?) == shared_pcr
                    && (left.slug != right.slug) == shared_pcr
            );
            let send = |body: &AgentProvisionRequestBody| -> Result<reqwest::RequestBuilder> {
                body.validate()?;
                arkret_signatures::agent::verify_agent_provision(body)?;
                Ok(controller
                    .post("/_arkret/self/agents")
                    .header("Idempotency-Key", unique_uuid7())
                    .canonical_json(body)?)
            };
            let before = self.snapshot().await?;
            let first = send(&left)?;
            let second = send(&right)?;
            let (a, b) = tokio::join!(first.send(), second.send());
            let (a, b) = (a?, b?);
            let (winner, accepted, rejected, loser) = match (a.status(), b.status()) {
                (StatusCode::OK, StatusCode::CONFLICT) => (&left, a, b, &right),
                (StatusCode::CONFLICT, StatusCode::OK) => (&right, b, a, &left),
                statuses => {
                    bail!("concurrent Agent claims returned {statuses:?}, shared PCR={shared_pcr}")
                }
            };
            let receipt: AgentProvisionResponseBody = accepted.json().await?;
            receipt.validate_for_request(winner)?;
            let problem: arkret_wire::Problem = rejected.json().await?;
            problem.validate()?;
            ensure!(problem.status == 409);
            if shared_pcr {
                ensure!(
                    problem.code() == "failed_precondition"
                        && problem.diagnostic_code() == "agent_pcr_genesis_declaration_conflict",
                    "wrong duplicate PCR refusal: {}",
                    problem.diagnostic_code()
                );
            } else {
                ensure!(
                    problem.code() == "duplicate_conflict",
                    "wrong duplicate selector refusal: {}",
                    problem.code()
                );
                self.invisible(controller, loser.agent_id()?).await?;
            }
            let after = self.snapshot().await?;
            Self::assert_atomic_birth(&before, &after, winner)?;
            ensure!(
                self.state(&winner.principal_control_realm_id(), winner.agent_id()?)
                    .await?
                    == Some(json!("active"))
            );
            let commits = after["stream_commits"]
                .as_array()
                .context("missing committed claims")?;
            ensure!(commits.iter().all(|row| row["commit_json"]["event_id"]
                != loser.provision_event.event.event_id.as_str()));
            let before = after;
            let retry = send(loser)?.send().await?;
            ensure!(retry.status() == StatusCode::CONFLICT);
            let replay: arkret_wire::Problem = retry.json().await?;
            ensure!(
                problem.code() == replay.code()
                    && problem.diagnostic_code() == replay.diagnostic_code()
                    && self.snapshot().await? == before,
                "retry of losing Agent claim changed accepted state"
            );
            self.collision_assertions += 8;
        }
        Ok(())
    }

    async fn reject_second_pcr_claim(
        &mut self,
        _server: &ArkretServer,
        controller: &TestActorClient,
        original: &AgentProvisionRequestBody,
        provision_event: &Event,
    ) -> Result<()> {
        let ActorId::Account { account_id } = &provision_event.actor_id else {
            bail!("first provision is not authored by its controller Account");
        };
        let principal = controller
            .principal
            .as_ref()
            .context("controller principal")?;
        let method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
            .map_err(anyhow::Error::msg)?;
        let local_id = format!("genesis-claim-collision-{}", unique_uuid7());
        let root_seed = arkret_canonical::sha256_bytes(local_id.as_bytes());
        let public = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            SigningKey::from_bytes(&root_seed)
                .verifying_key()
                .as_bytes(),
        );
        let did = Did::new(format!("did:key:{public}"))?;
        let agent_id = arkret_wire::project_did_to_core_id(&did)?;
        ensure!(
            &agent_id != original.agent_id()?,
            "PCR collision requires another Agent"
        );
        let slug = "genesis-claim-collision".to_owned();
        let scope_digest = arkret_signatures::agent::agent_requested_scope_digest(
            &agent_id,
            &account_id.principal_id,
            &original.requested_scope,
        )?;
        let candidate = sign(
            arkret_event_draft::bootstrap::build_agent_provision_intent(
                &account_id.principal_id,
                &principal.pcr_realm_id,
                &agent_id,
                &original.principal_control_realm_id(),
                &slug,
                &scope_digest,
                arkret_models_identity::handle::HandleVisibility::Private,
                None,
                arkret_event_draft::bootstrap::AgentProvisionIntentOptions {
                    controller_station_id: account_id.station_id.clone(),
                    created_at: arkret_canonical::Timestamp::now(),
                },
            )?,
            &method,
            principal.device_signing_key.to_bytes(),
        )?;
        candidate.verify_event_id_matches_content_with_digest_suite(
            arkret_canonical::DigestSuite::Sha256,
        )?;
        ensure!(
            candidate.event_id != provision_event.event_id
                && candidate.payload["principal_control_realm_id"]
                    == original.principal_control_realm_id().as_str(),
            "second provision is not a distinct content-bound claim of the same PCR id"
        );
        let mut request = original.clone();
        request.did = arkret_wire::DidKey::new(did.as_str()).map_err(anyhow::Error::msg)?;
        request.slug = slug;
        request.provision_event = arkret_wire::EventAdmissionSubmission::new(candidate);
        let before = self.snapshot().await?;
        // A second agent cannot reuse the first agent's signed genesis.
        crate::harness::expect_api_error(
            controller
                .post("/_arkret/self/agents")
                .header("Idempotency-Key", unique_uuid7())
                .canonical_json(&request)?,
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
        )
        .await?;
        ensure!(
            self.snapshot().await? == before,
            "second Agent reused the accepted PCR"
        );
        let problem = crate::harness::expect_api_error(
            controller
                .post("/_arkret/self/agents")
                .header("Idempotency-Key", unique_uuid7())
                .canonical_json(original)?,
            StatusCode::CONFLICT,
            "failed_precondition",
        )
        .await?;
        ensure!(
            serde_json::to_value(problem)?["reason_code"] == "agent_provisioning_already_declared",
            "new provisioning key reused an existing Agent"
        );
        ensure!(
            self.snapshot().await? == before,
            "another declaration changed accepted business or Agent state"
        );
        self.collision_assertions += 6;
        Ok(())
    }

    pub(super) async fn founded(
        &mut self,
        _server: &ArkretServer,
        controller: &TestActorClient,
        body: &AgentProvisionRequestBody,
        outcome: &AgentProvisionResponseBody,
        genesis: &Event,
    ) -> Result<()> {
        ensure!(outcome.principal_control_realm_id == genesis.require_realm_id()?);
        self.forward_assertions += 1;
        ensure!(
            self.state(
                &genesis.require_realm_id().expect("Realm event"),
                &outcome.agent_id
            )
            .await?
                == Some(json!("active")),
            "genesis did not establish the sole initial active current"
        );
        let submission = arkret_wire::EventAdmissionSubmission::new(genesis.clone());
        let frozen = arkret_canonical::canonical_json_bytes(&submission)?;
        let journal = tempfile::NamedTempFile::new()?;
        std::fs::write(journal.path(), &frozen)?;
        journal.as_file().sync_all()?;
        let recovered: arkret_wire::EventAdmissionSubmission =
            serde_json::from_slice(&std::fs::read(journal.path())?)?;
        ensure!(arkret_canonical::canonical_json_bytes(&recovered)? == frozen);
        let before = self.snapshot().await?;
        crate::harness::expect_api_error(
            controller.post("/_arkret/self/events").json(&recovered),
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
        )
        .await?;
        let url = self.database_url.clone();
        let realm = outcome.principal_control_realm_id.to_string();
        let commit:arkret_wire::StreamCommit=tokio::task::spawn_blocking(move || -> Result<_>{
            let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
            let row=db.query_one("SELECT commit_json FROM stream_commits WHERE commit_json->'stream_ref'->>'realm_id'=$1 AND commit_json->>'stream_position'='0' AND commit_json->'stream_ref'->>'kind'='realm'",&[&realm])?;
            Ok(serde_json::from_value(row.get(0))?)
        }).await??;
        commit.validate_content_address()?;
        ensure!(
            commit.event_ref == genesis.event_id
                && commit.stream_position == 0
                && commit.realm_id() == Some(&outcome.principal_control_realm_id),
            "joint admission lost the frozen genesis at position zero"
        );
        ensure!(
            self.snapshot().await? == before,
            "genesis replay changed durable state"
        );
        let replay = provision(controller, body, &self.key, StatusCode::OK).await?;
        ensure!(
            serde_json::to_value(replay)? == serde_json::to_value(outcome)?,
            "provision recovery changed its complete outcome"
        );
        self.forward_assertions += 5;

        let before_agent = self
            .state(
                &genesis.require_realm_id().expect("Realm event"),
                &outcome.agent_id,
            )
            .await?;
        let ordinary = crate::scenarios::human_device_producer_live::create_realm_with_join_rule(
            controller,
            "ordinary-create-does-not-activate-agent",
            "closed",
            &[],
        )
        .await?;
        ensure!(
            self.state(
                &genesis.require_realm_id().expect("Realm event"),
                &outcome.agent_id
            )
            .await?
                == before_agent
        );
        let url = self.database_url.clone();
        let declarations: i64 = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            Ok(db.query_one("SELECT count(*) FROM agent_pcr_genesis_declaration_current_states WHERE principal_control_realm_id=$1",
                &[&ordinary])?.get(0))
        }).await??;
        ensure!(
            declarations == 0,
            "ordinary Realm create entered the Agent declaration index"
        );
        self.forward_assertions += 2;
        self.genesis_cut = Some(
            self.genesis_cut(&genesis.require_realm_id().expect("Realm event"))
                .await?,
        );
        Ok(())
    }

    pub(super) async fn bound(
        &mut self,
        server: &ArkretServer,
        controller: &TestActorClient,
        outcome: &AgentProvisionResponseBody,
        body: &AgentProvisionRequestBody,
    ) -> Result<()> {
        ensure!(
            self.state(&outcome.principal_control_realm_id, &outcome.agent_id)
                .await?
                == Some(json!("active")),
            "accepted genesis did not activate the Agent"
        );
        ensure!(
            Some(
                self.genesis_cut(&outcome.principal_control_realm_id)
                    .await?
            ) == self.genesis_cut,
            "provision completion rewrote the accepted genesis lifecycle cut"
        );
        self.forward_assertions += 1;
        ensure!(
            outcome.agent_account_id.principal_id == outcome.agent_id
                && outcome.agent_account_id.station_id == outcome.controller_account_id.station_id
                && !outcome.station_base_url.is_empty()
                && !outcome.auth_base_url.is_empty()
        );
        self.forward_assertions += 1;
        let view: arkret_models_collaboration::agent_operations::AgentControllerView =
            serde_json::from_value(
                expect_json(
                    controller.get(&format!("/_arkret/self/agents/{}", outcome.agent_id)),
                    StatusCode::OK,
                )
                .await?,
            )?;
        ensure!(
            view.agent.agent_id == outcome.agent_id,
            "complete Agent is not visible"
        );
        ensure!(view.agent.readiness.state == arkret_models_collaboration::agent_operations::AgentReadinessState::NotReady
            && view.agent.readiness.blockers.contains(&arkret_models_collaboration::agent_operations::AgentReadinessBlocker::RuntimeKeyMissing)
            && view.grants.is_empty(), "provision completion granted runtime readiness or Realm authority");
        let realm = outcome.principal_control_realm_id.to_string();
        let url = self.database_url.clone();
        let counts: (i64, i64, i64) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            let row = db.query_one("SELECT (SELECT count(*) FROM actor_profile_current_states WHERE realm_id=$1), (SELECT count(*) FROM agent_key_current_states WHERE realm_id=$1), (SELECT count(*) FROM key_backup_active_series_current_states WHERE realm_id=$1)", &[&realm])?;
            Ok((row.get(0),row.get(1),row.get(2)))
        }).await??;
        ensure!(
            counts == (0, 0, 0),
            "provision completion prewrote profile, runtime key or backup projection"
        );
        let original = body;
        let scope_digest = arkret_signatures::agent::agent_requested_scope_digest(
            &outcome.agent_id,
            &controller
                .principal
                .as_ref()
                .context("controller principal")?
                .core_id,
            &original.requested_scope,
        )?;
        ensure!(
            original.provision_event.event.payload["requested_scope_digest"] == json!(scope_digest)
                && original.genesis_event.event.payload["birth_anchor_assertion"]["requested_scope_digest"]
                    == json!(scope_digest)
                && original
                    .provision_event
                    .event
                    .payload
                    .get("controller_authorization_ref")
                    .is_none()
                && view.key_state.principal_control_realm_id == outcome.principal_control_realm_id,
            "controller scope or Agent PCR differs from the provision"
        );
        let before = self.snapshot().await?;
        let replay = provision(controller, body, &self.key, StatusCode::OK).await?;
        ensure!(
            serde_json::to_value(replay)? == serde_json::to_value(outcome)?
                && self.snapshot().await? == before,
            "complete replay changed original outcome or accepted state"
        );
        let alternate = Self::new_declaration(controller, original, "alternate-intent")?;
        let before = self.snapshot().await?;
        crate::harness::expect_api_error(
            controller
                .post("/_arkret/self/agents")
                .header("Idempotency-Key", self.key.as_str())
                .canonical_json(&alternate)?,
            StatusCode::CONFLICT,
            "duplicate_conflict",
        )
        .await?;
        ensure!(
            self.snapshot().await? == before,
            "changed signed declaration reused an existing provision allocation"
        );
        self.forward_assertions += 2;
        self.forward_assertions += 4;
        self.forward_assertions += 3;
        self.concurrent_claims(
            server,
            controller,
            &outcome.controller_account_id,
            &body.requested_scope,
        )
        .await?;
        Ok(())
    }
}

pub async fn run_agent_genesis_production_cases() -> Result<SuiteExecutionResult> {
    run_agent_genesis_production_cases_for_mode(true).await
}

pub async fn run_agent_provision_authority_boundary() -> Result<()> {
    for development in [true, false] {
        let result = run_agent_genesis_production_cases_for_mode(development).await?;
        println!("Agent provision development_mode={development}: {result:#?}");
    }
    Ok(())
}

async fn run_agent_genesis_production_cases_for_mode(
    development: bool,
) -> Result<SuiteExecutionResult> {
    run_agent_provision_cases(development, false).await
}

pub async fn run_agent_provision_key_scope_boundary() -> Result<()> {
    for development in [true, false] {
        run_agent_provision_cases(development, true).await?;
    }
    Ok(())
}

async fn run_agent_provision_cases(
    development: bool,
    scope_matrix: bool,
) -> Result<SuiteExecutionResult> {
    let name = if development {
        "agent-genesis-development"
    } else {
        "agent-genesis-production"
    };
    let database = database(name)?.context("Agent named production cases require PostgreSQL")?;
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let mut env = station_env(&database.connect_url, &coauth);
    // The local issuer fixture is an explicitly allowed loopback participant;
    // production mode still enforces the normal Event proof/admission path.
    env.push((
        "COLAND_EGRESS_ALLOW_PRIVATE_NETWORKS".to_owned(),
        "true".to_owned(),
    ));
    env.push((
        "COLAND_EGRESS_ALLOWED_HOSTS".to_owned(),
        "127.0.0.1".to_owned(),
    ));
    env.push(("COLAND_DEVELOPMENT_MODE".to_owned(), "true".to_owned()));
    let mut group = TestServerGroup::try_multi_external_with_node_envs(name, &[env])
        .await?
        .context("Agent named production cases require the current Coland binary")?;
    let (controller, account) = standard_client(
        group.server(0),
        &coauth,
        "genesis-controller",
        CONTROLLER_DEVICE,
    )
    .await?;
    // The existing controller fixture obtains its founding session through a
    // development seam. Switch the owned process before any Agent ceremony
    // and keep that bootstrap explicitly outside the provision observations.
    if !development {
        group
            .server_mut(0)
            .restart_external_process_with_development_mode(false)
            .await?;
    }
    let station = group.server(0);
    let mut evidence = ProvisionEvidence {
        key: IdempotencyKey::new(unique_uuid7()).map_err(anyhow::Error::msg)?,
        database_url: database.connect_url.clone(),
        forward_assertions: 0,
        negative_assertions: 0,
        collision_assertions: 0,
        batch_assertions: 0,
        genesis_cut: None,
        lost_reply: None,
        scope_matrix,
        scope_assertions: 0,
    };
    let mut scope = requested_scope(&runtime_operations())?;
    if scope_matrix {
        scope.resources.push(serde_json::from_value(json!({"kind":"realm", "realm_id":RealmId::from_event_id(&EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[11;32]))}))?);
        let mut required = arkret_models_kernel::governance::grant_constraint::GrantConstraint::new(
            arkret_models_kernel::governance::grant_constraint::GrantConstraintKind::ClaimBased,
            arkret_models_kernel::governance::grant_constraint::GrantConstraintEffect::Allow,
        );
        required.constraint_subkind = Some(
            arkret_models_kernel::governance::grant_constraint::GrantConstraintSubkind::Approval,
        );
        required.approval_required = Some(true);
        scope.constraints.make_present().push(required);
    }
    AgentRuntimeSession::authorize_observed(
        station,
        &AgentSessionIssuer::Fixture(&coauth),
        &controller,
        &account,
        "genesis-agent",
        scope,
        Some(&mut evidence),
    )
    .await?;
    if scope_matrix {
        ensure!(
            evidence.scope_assertions == 7,
            "key scope matrix was not fully observed"
        );
        println!(
            "[agent-provision-scope] development_mode={development} observations={} narrower_key_accepted=1 certified_scope_substitutions_rejected=3 complete_footprints_unchanged=3",
            evidence.scope_assertions
        );
    }
    Ok(SuiteExecutionResult {
        entrypoint: "ak.suite.agent.vectors.v1",
        fixture: "agent-vectors-fixture.json",
        cases: vec![
            CaseExecutionResult {
                case_id: "agent_pcr_genesis_forward_declaration".into(),
                assertions: evidence.forward_assertions,
            },
            CaseExecutionResult {
                case_id: "agent_pcr_genesis_without_declaration_rejected".into(),
                assertions: evidence.negative_assertions,
            },
            CaseExecutionResult {
                case_id: "two_provisions_declaring_one_realm_id_rejected".into(),
                assertions: evidence.collision_assertions,
            },
            CaseExecutionResult {
                case_id: "agent_pcr_genesis_same_batch_rejected".into(),
                assertions: evidence.batch_assertions,
            },
        ],
    })
}

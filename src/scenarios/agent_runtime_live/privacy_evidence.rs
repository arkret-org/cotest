//! Public history and verifier-private disclosure decisions on a real Station.

use serde_json::Value;

use super::*;
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows_with_agent_stores;

fn sign_disclosure(
    controller: &TestActorClient,
    disclosure: &mut AgentRequestedScopeDisclosure,
) -> Result<()> {
    let principal = controller
        .principal
        .as_ref()
        .context("accepted controller")?;
    disclosure.proofs[0].created_at = disclosure.issued_at;
    disclosure.proofs[0].jws = arkret_signatures::sign_ed25519_detached_jws(
        &principal.device_signing_key,
        &disclosure.canonical_proof_binding_bytes(&disclosure.proofs[0])?,
    )?;
    Ok(())
}

async fn refused_submission(
    controller: &TestActorClient,
    database: &str,
    submission: &arkret_wire::EventAdmissionSubmission,
    label: &str,
) -> Result<()> {
    let before = acceptance_rows_with_agent_stores(database, true).await?;
    let response = controller
        .post("/_arkret/self/events")
        .header("Content-Type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(submission)?)
        .send()
        .await?;
    ensure!(
        response.status().is_client_error(),
        "{label} was not an actual client refusal: {}",
        response.status()
    );
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        acceptance_rows_with_agent_stores(database, true).await? == before,
        "{label} changed full accepted/Agent state"
    );
    println!(
        "[agent-privacy] rejected={label} status={} code={} full_business_footprint_unchanged=1",
        problem.status,
        problem.code()
    );
    Ok(())
}

fn excludes_private_scope(value: &Value, scope: &Value, marker: &str) -> bool {
    if value == scope {
        return false;
    }
    match value {
        Value::Object(map) => {
            !map.contains_key("requested_scope")
                && map
                    .values()
                    .all(|v| excludes_private_scope(v, scope, marker))
        }
        Value::Array(items) => items
            .iter()
            .all(|v| excludes_private_scope(v, scope, marker)),
        Value::String(s) => !s.contains(marker),
        _ => true,
    }
}

async fn public_history(
    _station: &ArkretServer,
    agent: &AgentRuntimeSession,
    scope: &AgentKeyScope,
    marker: &str,
) -> Result<()> {
    ensure!(
        agent.agent_did.as_str().starts_with("did:key:z"),
        "owned Agent must use a did:key birth anchor with zero public DID history, got {}",
        agent.agent_did
    );
    arkret_identity::contact_producer_identity::decode_ed25519_did_key_birth_pubkey(
        &agent.agent_did,
    )?;
    ensure!(
        arkret_identity::DidWebvhResolver::log_url(&agent.agent_did).is_err(),
        "did:key owned Agent must not expose a public WebVH log URL"
    );
    let did_value = json!(agent.agent_did);
    let mut forbidden = vec![serde_json::to_value(scope)?];
    for selector in &scope.resources {
        forbidden.push(serde_json::to_value(selector)?);
    }
    for constraint in &scope.constraints {
        forbidden.push(serde_json::to_value(constraint)?);
    }
    ensure!(
        forbidden
            .iter()
            .all(|private| excludes_private_scope(&did_value, private, marker)),
        "Agent birth DID disclosed private scope or constraint marker"
    );
    println!(
        "[agent-privacy] actual_public_history_entries=0 did_key_birth_anchor=1 private_scope_and_marker_absent=1"
    );
    Ok(())
}

async fn no_raw_disclosure_persistence(database: &str) -> Result<()> {
    let database = database.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::RepeatableRead)
            .start()?;
        let tables = tx.query(
            "SELECT tablename::text FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
            &[],
        )?;
        let pattern = "%ak.schema.agent_requested_scope_disclosure.v1%";
        for row in tables {
            let name: String = row.get(0);
            ensure!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "unsafe catalog table name"
            );
            let query =
                format!("SELECT count(*) FROM public.{name} r WHERE to_jsonb(r)::text LIKE $1");
            let count: i64 = tx.query_one(&query, &[&pattern])?.get(0);
            ensure!(
                count == 0,
                "non-retaining verifier persisted raw disclosure in {name}"
            );
        }
        tx.commit()?;
        Ok(())
    })
    .await??;
    println!(
        "[agent-privacy] raw_disclosure_schema_marker_absent_from_all_public_tables=1 retention_mode=none"
    );
    Ok(())
}

pub async fn run_agent_requested_scope_privacy_production()
-> Result<crate::conformance::SuiteExecutionResult> {
    let name = "agent-private-scope-production";
    let database = database(name)?.context("real PostgreSQL required")?;
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let group = TestServerGroup::try_multi_external_with_node_envs(
        name,
        &[station_env(&database.connect_url, &coauth)],
    )
    .await?
    .context("actual Station required")?;
    let station = group.server(0);
    let (controller, account) = standard_client(
        station,
        &coauth,
        "private-scope-controller",
        CONTROLLER_DEVICE,
    )
    .await?;
    let marker = format!("private_scope_{}", unique_uuid7().replace('-', "_"));
    let mut scope = requested_scope(&runtime_operations())?;
    scope.constraints = vec![serde_json::from_value(json!({
        "constraint_kind": "scope_limitation", "effect": "allow", "allowed_data_labels": [marker],
    }))?]
    .into();
    let mut agent = AgentRuntimeSession::establish_observed(
        station,
        AgentSessionIssuer::Fixture(&coauth),
        &controller,
        &account,
        "private-scope-agent",
        scope.clone(),
        None,
    )
    .await?;
    ensure!(
        agent
            .runtime
            .get("/_arkret/self/device-messages")
            .send()
            .await?
            .status()
            == StatusCode::OK,
        "the constraint-preserving fixture grant was not consumed by the actual Station"
    );
    public_history(station, &agent, &scope, &marker).await?;
    no_raw_disclosure_persistence(&database.connect_url).await?;
    let material =
        pairing_expiry_evidence::replacement_material(station, &controller, &account, &agent)
            .await?;
    let supported_payload = AgentKeyAuthorizePayload::try_from(&material.submission.event)?;
    let mut unsupported = supported_payload.clone();
    unsupported.agent_key_scope.constraints.make_present()[0]
        .allowed_endpoints
        .push("https://private-scope.example".to_owned());
    let rejected = coauth
        .bind_agent_runtime_grant(
            "unrepresented-constraint",
            &material.submission.event.event_id,
            &unsupported,
            &material.key.verifying_key(),
        )
        .expect_err("fixture must reject every unrepresented constraint field");
    ensure!(
        rejected
            .to_string()
            .contains("unrepresented key constraint"),
        "wrong fixture refusal: {rejected}"
    );
    let mut empty_intersection = supported_payload;
    let mut disjoint = empty_intersection.agent_key_scope.constraints[0].clone();
    disjoint.allowed_data_labels = vec!["disjoint_private_label".to_owned()];
    empty_intersection
        .agent_key_scope
        .constraints
        .make_present()
        .push(disjoint);
    let rejected = coauth
        .bind_agent_runtime_grant(
            "empty-constraint-intersection",
            &material.submission.event.event_id,
            &empty_intersection,
            &material.key.verifying_key(),
        )
        .expect_err("an empty mandatory intersection cannot become unrestricted");
    ensure!(
        rejected
            .to_string()
            .contains("empty mandatory label intersection"),
        "wrong empty intersection refusal: {rejected}"
    );
    let registry = arkret_schema_conformance::schema_registry_from_spec_artifacts(
        crate::conformance::spec_artifacts_root(),
    )?;
    registry.validate_value(
        "ak.schema.agent_requested_scope_disclosure.v1",
        &serde_json::to_value(&material.disclosure)?,
    )?;
    material.disclosure.validate()?;
    let controller_key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: controller
            .principal
            .as_ref()
            .context("controller")?
            .device_signing_key
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    let verify = |value: &AgentRequestedScopeDisclosure| -> Result<()> {
        let proof = &value.proofs[0];
        arkret_signatures::Ed25519DetachedJwsVerifier::new()
            .verify_detached_jws(
                &proof.jws,
                &value.canonical_proof_binding_bytes(proof)?,
                &controller_key,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))
    };
    verify(&material.disclosure)?;

    let mut stale_disclosure = material.disclosure.clone();
    stale_disclosure.expires_at = stale_disclosure.issued_at;
    sign_disclosure(&controller, &mut stale_disclosure)?;
    ensure!(
        stale_disclosure.validate().is_err(),
        "zero-duration disclosure passed validation"
    );

    let mut replaced = material.disclosure.clone();
    replaced.challenge = NonEmptyString::new("another-challenge").map_err(anyhow::Error::msg)?;
    ensure!(
        verify(&replaced).is_err(),
        "proof survived a challenge substitution"
    );
    let mut mirrored = serde_json::to_value(&material.disclosure)?;
    mirrored["proofs"][0]["payload_digest"] =
        serde_json::to_value(material.disclosure.payload_digest()?)?;
    ensure!(
        serde_json::from_value::<AgentRequestedScopeDisclosure>(mirrored.clone()).is_err()
            && registry
                .validate_value("ak.schema.agent_requested_scope_disclosure.v1", &mirrored)
                .is_err(),
        "legacy digest mirror must be rejected by the SDK and schema"
    );

    let material =
        pairing_expiry_evidence::replacement_material(station, &controller, &account, &agent)
            .await?;
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(
                    &material.submission,
                )?),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
        bail!("replacement ak.agent.key.authorize was not accepted: {outcome:?}");
    };
    let before_retry = acceptance_rows_with_agent_stores(&database.connect_url, true).await?;
    let replay: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(
                    &material.submission,
                )?),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted {
        commit: replay_commit,
        ..
    } = replay
    else {
        bail!("exact retry failed: {replay:?}");
    };
    ensure!(
        replay_commit.event_ref == commit.event_ref,
        "exact retry created another authorization"
    );
    ensure!(
        acceptance_rows_with_agent_stores(&database.connect_url, true).await? == before_retry,
        "exact retry changed durable accepted/Agent state"
    );

    let mut other_intent = material.submission.clone();
    let payload = AgentKeyAuthorizePayload::try_from(&material.submission.event)?;
    let principal = controller.principal.as_ref().context("controller")?;
    let method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    other_intent.event = sign(
        arkret_event_draft::build_agent_key_authorize_intent(
            &payload,
            ScopeRef::Realm {
                realm_id: agent.agent_pcr.clone(),
            },
            ActorId::account(agent.agent_account.clone()),
            ActorId::account(account.clone()),
            agent.delegation.clone(),
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(1),
        )?
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
        &method,
        principal.device_signing_key.to_bytes(),
    )?;
    ensure!(
        other_intent.event.event_id != material.submission.event.event_id,
        "cross-intent replay is not distinct"
    );
    refused_submission(
        &controller,
        &database.connect_url,
        &other_intent,
        "cross_intent_stale_cas",
    )
    .await?;
    agent.key_authorization = commit.event_ref;
    public_history(station, &agent, &scope, &marker).await?;
    no_raw_disclosure_persistence(&database.connect_url).await?;
    Ok(crate::conformance::SuiteExecutionResult {
        entrypoint: "ak.suite.agent.vectors.v1",
        fixture: "agent-vectors-fixture.json",
        cases: vec![crate::conformance::CaseExecutionResult {
            case_id: "agent_requested_scope_privacy".to_owned(),
            assertions: 4,
        }],
    })
}

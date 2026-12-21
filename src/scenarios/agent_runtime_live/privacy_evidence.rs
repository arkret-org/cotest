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
    use ed25519_dalek::Signer as _;
    disclosure.proofs[0].created_at = disclosure.issued_at;
    let sig = principal
        .device_signing_key
        .sign(&disclosure.canonical_proof_binding_bytes(&disclosure.proofs[0])?)
        .to_bytes();
    disclosure.proofs[0].signature = arkret_canonical::base64url_encode(sig);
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

fn private_birth_identity(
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
        "[agent-privacy] public_webvh_log_url_rejected=1 did_key_birth_anchor=1 private_scope_and_marker_absent=1"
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
    private_birth_identity(&agent, &scope, &marker)?;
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
    // The controller's provision was accepted with this exact scope. Its PCR
    // birth signature and provision digest were checked in provision_bound_agent.
    // This isolated verifier check never sends a private response with a key grant.
    let controller_id = &account.principal_id;
    let agent_id = &agent.agent_account.principal_id;
    let commitment =
        arkret_signatures::agent::agent_requested_scope_digest(agent_id, controller_id, &scope)?;
    let principal = controller.principal.as_ref().context("controller")?;
    let method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let controller_key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: principal
            .device_signing_key
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)
        .map_err(|error| anyhow::anyhow!("private challenge entropy: {error}"))?;
    let challenge = NonEmptyString::new(arkret_canonical::base64url_encode(nonce))
        .map_err(anyhow::Error::msg)?;
    let request_id = RequestId::new(format!("ak:request:{}", unique_uuid7()))?;
    let audience =
        NonEmptyString::new(station.service_id().to_string()).map_err(anyhow::Error::msg)?;
    let issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut disclosure = AgentRequestedScopeDisclosure {
        schema: SchemaId::AgentRequestedScopeDisclosureV1,
        request_id: request_id.clone(),
        agent_id: agent_id.clone(),
        controller_principal_id: controller_id.clone(),
        requested_scope: scope.clone(),
        verifier_id: station.service_id().clone(),
        audience: audience.clone(),
        challenge: challenge.clone(),
        issued_at,
        expires_at: issued_at + jiff::SignedDuration::from_secs(240),
        proofs: [
            arkret_models_collaboration::agent_scope::AgentRequestedScopeDisclosureProof {
                verification_method: method.clone(),
                created_at: issued_at,
                signature: arkret_canonical::base64url_encode([0u8; 64]),
            },
        ],
    };
    sign_disclosure(&controller, &mut disclosure)?;
    let registry = arkret_schema_conformance::schema_registry_from_spec_artifacts(
        crate::conformance::spec_artifacts_root(),
    )?;
    registry.validate_value(
        "ak.schema.agent_requested_scope_disclosure.v1",
        &serde_json::to_value(&disclosure)?,
    )?;
    let verify = |value: &AgentRequestedScopeDisclosure| -> Result<()> {
        value.validate_at(arkret_canonical::Timestamp::now())?;
        ensure!(value.proofs[0].verification_method == method);
        arkret_signatures::agent::verify_requested_scope_disclosure_proof(value, &controller_key)?;
        ensure!(
            value.request_id == request_id
                && value.challenge == challenge
                && value.verifier_id == *station.service_id()
                && value.audience == audience
                && &value.agent_id == agent_id
                && &value.controller_principal_id == controller_id
        );
        ensure!(
            arkret_signatures::agent::agent_requested_scope_digest(
                agent_id,
                controller_id,
                &value.requested_scope
            )? == commitment
        );
        Ok(())
    };
    verify(&disclosure)?;
    ensure!(disclosure.validate_at(disclosure.expires_at).is_err());
    for field in [
        "audience",
        "verifier",
        "challenge",
        "request",
        "scope",
        "lifetime",
    ] {
        let mut changed = disclosure.clone();
        match field {
            "audience" => {
                changed.audience =
                    NonEmptyString::new("https://other.example").map_err(anyhow::Error::msg)?
            }
            "verifier" => changed.verifier_id = DidCoreId::new("ak:did_core:web:other.example")?,
            "challenge" => {
                changed.challenge =
                    NonEmptyString::new("other-private-challenge").map_err(anyhow::Error::msg)?
            }
            "request" => {
                changed.request_id = RequestId::new(format!("ak:request:{}", unique_uuid7()))?
            }
            "scope" => changed.requested_scope.constraints = Default::default(),
            _ => changed.expires_at = issued_at + jiff::SignedDuration::from_secs(301),
        }
        sign_disclosure(&controller, &mut changed)?;
        ensure!(
            verify(&changed).is_err(),
            "accepted re-signed {field} substitution"
        );
    }
    let mut stale_disclosure = disclosure.clone();
    stale_disclosure.expires_at = stale_disclosure.issued_at;
    sign_disclosure(&controller, &mut stale_disclosure)?;
    ensure!(
        stale_disclosure.validate().is_err(),
        "zero-duration disclosure passed validation"
    );

    let mut replaced = disclosure.clone();
    replaced.challenge = NonEmptyString::new("another-challenge").map_err(anyhow::Error::msg)?;
    ensure!(
        verify(&replaced).is_err(),
        "proof survived a challenge substitution"
    );
    let mut mirrored = serde_json::to_value(&disclosure)?;
    mirrored["proofs"][0]["payload_digest"] = serde_json::to_value(disclosure.payload_digest()?)?;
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
    private_birth_identity(&agent, &scope, &marker)?;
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

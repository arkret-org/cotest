//! Five real Applet installation operations; observations alone never authorize.
use arkret_models_applet::applet_installation_authority::{
    AppletAuthorityMaterialRequestBody, AppletAuthorityMaterialResponseBody,
    AppletInstallationCurrentBinding,
};
use arkret_models_applet::{
    AppletInstallResponseBody, AppletRevokePreviewRequestBody, AppletRevokePreviewResponseBody,
    AppletRevokeRequestBody, AppletRevokeResponseBody,
};
use arkret_models_kernel::events_payloads::capability::CapabilityRevokePayload;
use arkret_wire::{
    AppletRevokeMode, CommittedEventFullView, EventAdmissionSubmission, EventKind, RealmId,
    ScopeRef,
};
use garth::applet_configuration::{AppletFailure, InstallDispatch, same_install_originals};

use super::*;
use crate::harness::{ArkretServer, expect_json};
use crate::scenarios::call_recording_live::service::RecorderService;
use crate::scenarios::mls_lifecycle_live::{Member, accepted_full_view};

const SCOPE: [&str; 5] = [
    "ak.self.applet.install.read.preview.v1",
    "ak.self.applet.command.install.v1",
    "ak.edge.applet.authority_material.read.resolve.v1",
    "ak.self.applet.revoke.read.preview.v1",
    "ak.self.applet.command.revoke.v1",
];

/// Observe only this case's durable authority/effects. HTTP nonce/cache rows
/// are not business effects, and are deliberately outside this comparison.
pub(super) async fn originals(
    database: &str,
    realm: &RealmId,
    applet: &arkret_wire::AppletId,
) -> Result<Value> {
    let database = database.to_owned();
    let realm = realm.to_string();
    let applet = applet.to_string();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let mut result = serde_json::Map::new();
        for (name, query) in [
            ("installations", "SELECT to_jsonb(r) FROM applet_installations r WHERE applet_id=$2 AND $1<>'' ORDER BY to_jsonb(r)::text"),
            ("registration_instances", "SELECT to_jsonb(r) FROM applet_registration_instances r WHERE realm_id=$1 AND applet_id=$2 ORDER BY to_jsonb(r)::text"),
            ("registration_current", "SELECT to_jsonb(r) FROM applet_registration_current_states r WHERE realm_id=$1 AND applet_id=$2 ORDER BY to_jsonb(r)::text"),
            ("sources", "SELECT to_jsonb(r) FROM applet_grant_registration_sources r WHERE realm_id=$1 AND applet_id=$2 ORDER BY to_jsonb(r)::text"),
            ("grants", "SELECT to_jsonb(r) FROM capability_grant_current_states r WHERE realm_id=$1 AND $2<>'' ORDER BY to_jsonb(r)::text"),
            ("quota_counters", "SELECT to_jsonb(r) FROM capability_quota_counters r WHERE grant_id IN (SELECT grant_id FROM capability_grant_current_states WHERE realm_id=$1) AND $2<>'' ORDER BY to_jsonb(r)::text"),
            ("quota_buckets", "SELECT to_jsonb(r) FROM capability_quota_buckets r WHERE grant_id IN (SELECT grant_id FROM capability_grant_current_states WHERE realm_id=$1) AND $2<>'' ORDER BY to_jsonb(r)::text"),
            ("quota_consumptions", "SELECT to_jsonb(r) FROM capability_quota_consumptions r WHERE grant_id IN (SELECT grant_id FROM capability_grant_current_states WHERE realm_id=$1) AND $2<>'' ORDER BY to_jsonb(r)::text"),
            ("transactions", "SELECT to_jsonb(r) FROM applet_transactions r WHERE applet_id=$2 AND $1<>'' ORDER BY to_jsonb(r)::text"),
        ] {
            let rows = db.query(query, &[&realm, &applet])?;
            result.insert(name.into(), json!(rows.into_iter().map(|r| r.get::<_, Value>(0)).collect::<Vec<_>>()));
        }
        let rows = db.query("SELECT to_jsonb(i) FROM idempotency_keys i WHERE i.operation LIKE 'ak.self.applet.%' AND $1<>'' AND $2<>'' ORDER BY to_jsonb(i)::text", &[&realm,&applet])?;
        result.insert("idempotency".into(),json!(rows.into_iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>()));
        let rows = db.query("SELECT to_jsonb(e) FROM canonical_events e WHERE e.realm_id=$1 AND $2<>'' ORDER BY e.id", &[&realm,&applet])?;
        result.insert("events".into(),json!(rows.into_iter().map(|r|r.get::<_,Value>(0)).collect::<Vec<_>>()));
        let rows = db.query("SELECT e.envelope,c.commit_json FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE c.realm_id=$1 AND $2<>'' ORDER BY c.stream_key,c.stream_position", &[&realm,&applet])?;
        result.insert("committed".into(), json!(rows.into_iter().map(|r| json!({"event":r.get::<_,Value>(0),"commit":r.get::<_,Value>(1)})).collect::<Vec<_>>()));
        Ok(Value::Object(result))
    }).await?
}

fn only<'a>(value: &'a Value, name: &str) -> Result<&'a Value> {
    let [row] = value[name]
        .as_array()
        .context("native collection absent")?
        .as_slice()
    else {
        anyhow::bail!("native {name} must contain exactly one real row");
    };
    Ok(row)
}

pub(super) fn require_original(snapshot: &Value, original: &CommittedEventFullView) -> Result<()> {
    let found = snapshot["committed"]
        .as_array()
        .context("native committed originals absent")?
        .iter()
        .filter(|row| row["event"]["event_id"] == json!(original.event.event_id))
        .collect::<Vec<_>>();
    ensure!(
        found.len() == 1
            && found[0]["event"] == json!(original.event)
            && found[0]["commit"] == json!(original.commit),
        "PG original differs from the exact public Event/Commit"
    );
    Ok(())
}

fn require_material(
    material: &AppletAuthorityMaterialResponseBody,
    request: &AppletAuthorityMaterialRequestBody,
    install: &AppletInstallResponseBody,
    registration: &CommittedEventFullView,
    grant: &CommittedEventFullView,
    active: bool,
) -> Result<()> {
    material.validate_for_request(&install.applet_id, request)?;
    ensure!(
        material.service_id == install.service_id
            && material.registration.as_ref().is_some_and(|original| {
                original.event == registration.event && original.commit == registration.commit
            })
            && material.grant_events.len() == 1
            && material.grant_events[0].event == grant.event
            && material.grant_events[0].commit == grant.commit,
        "material substituted another historical registration or Service parent"
    );
    match (&material.current_binding, active) {
        (
            AppletInstallationCurrentBinding::Active {
                registration_ref,
                registration_epoch,
                service_id,
            },
            true,
        ) => {
            ensure!(
                registration_ref.event_id == registration.event.event_id
                    && registration_ref.commit_id == registration.commit.commit_id
                    && registration_ref.stream_ref == registration.commit.stream_ref
                    && registration_ref.stream_position == registration.commit.stream_position
                    && registration_epoch == &install.registration_epoch
                    && service_id == &install.service_id,
                "active binding has another original cut"
            );
        }
        (AppletInstallationCurrentBinding::Inactive, false) => {}
        _ => anyhow::bail!("material reported the wrong current installation state"),
    }
    Ok(())
}

async fn material(
    service: &RecorderService,
    station: &ArkretServer,
    request: &AppletAuthorityMaterialRequestBody,
) -> Result<AppletAuthorityMaterialResponseBody> {
    Ok(serde_json::from_value(
        expect_json(
            service.authority_material_request(station, request)?,
            reqwest::StatusCode::OK,
        )
        .await?,
    )?)
}

async fn rejected(
    changed_request: reqwest::RequestBuilder,
    code: &str,
    reason: Option<&str>,
) -> Result<Value> {
    let sent = cotest_test_support::operation_observation::freeze_request(&changed_request)?
        .context("missing rejected request")?;
    let body = sent
        .body()
        .and_then(reqwest::Body::as_bytes)
        .context("missing rejected bytes")?;
    let status = if code == "capability_denied" {
        reqwest::StatusCode::FORBIDDEN
    } else {
        reqwest::StatusCode::CONFLICT
    };
    let received = crate::harness::expect_response(changed_request, status).await?;
    let conflict = received.json()?;
    ensure!(
        conflict["type"] == format!("https://arkret.org/problems/{code}")
            && conflict["status"] == status.as_u16()
            && conflict.get("reason_code").and_then(Value::as_str) == reason,
        "wrong Applet rejection: {conflict}"
    );
    let problem: arkret_wire::Problem = serde_json::from_slice(&received.body)?;
    problem.validate()?;
    let expected = match code {
        "failed_precondition" => AppletFailure::Conflict,
        "capability_denied" => AppletFailure::Permission,
        "duplicate_conflict" => AppletFailure::Other,
        _ => anyhow::bail!("unexpected Applet rejection class {code}"),
    };
    ensure!(
        AppletFailure::from_problem(status.as_u16(), &problem, arkret_wire::RetryHint::Absent)
            == expected,
        "Garth misclassified Applet rejection {code} / {reason:?}"
    );
    Ok(json!({
        "method": sent.method().as_str(),
        "url": sent.url().as_str(),
        "explicit_request_headers": {"idempotency-key": sent.headers()["idempotency-key"].to_str()?},
        "request_body": serde_json::from_slice::<Value>(body)?,
        "request_json_base64url": arkret_canonical::base64url_encode(body),
        "response_status": received.status.as_u16(),
        "response_body": conflict,
        "decoded_response_bytes_base64url": arkret_canonical::base64url_encode(&received.body)
    }))
}

async fn scenario() -> Result<Value> {
    let deployment =
        crate::harness::deployment::actual_agent_deployment("native-applet-installations").await?;
    let member = Member::from_client(deployment.controller.clone(), deployment.account.clone())?;
    let realm: RealmId = crate::scenarios::human_device_producer_live::create_realm_with_join_rule(
        &member.client,
        "Native Applet installation",
        "public",
        &[&deployment.station],
    )
    .await?
    .parse()?;
    let successor = super::mls_interop::member(
        crate::harness::deployment::additional_controller(
            &deployment,
            "successor",
            "ak:device:01904100-0000-7000-8000-000000000002",
        )
        .await?,
        deployment.station.service_id(),
    )?;
    crate::scenarios::human_device_producer_live::prepare_join(
        &successor.client,
        realm.as_str(),
        &deployment.station,
        &arkret_identifiers::new_prefixed_uuid7("ak:request:"),
        arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent::MemberJoin,
    )
    .await?;
    let join = successor
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            crate::scenarios::human_device_producer_live::membership_payload(
                realm.as_str(),
                successor.account.clone(),
                arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Join,
                "native configuration successor",
            )?,
        )
        .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &successor.client,
        &successor.account,
        successor.device.as_str(),
        &join,
    )
    .await?;
    let service = RecorderService::start(&deployment).await?;
    let resolution = service.current_resolution(&deployment.station).await?;
    ensure!(
        service.service_id() != deployment.station.service_id(),
        "Applet cannot borrow Station identity"
    );
    let database = deployment
        .station
        .owned_database_url()
        .context("native Applet database absent")?;
    let before = originals(database, &realm, &service.package.applet_id).await?;
    ensure!(
        before["installations"] == json!([])
            && before["sources"] == json!([])
            && before["grants"] == json!([]),
        "fresh Applet already has an installation or Grant"
    );

    // This existing shared helper makes the real preview call, preserving the
    // signed package, authoring basis and returned plan digest for exact replay.
    let (install_request, registration_event, grant_event) = service
        .installation_request(&deployment.station, &member, &realm)
        .await?;
    let after_preview = originals(database, &realm, &service.package.applet_id).await?;
    ensure!(
        after_preview == before,
        "install preview wrote business authority"
    );
    let original_bytes = serde_json::to_vec(&install_request)?;
    let install_key = InstallDispatch::Confirm.idempotency_key(&install_request.plan_digest);
    let send_install = |key: &str, body: &arkret_models_applet::AppletInstallRequestBody| {
        member
            .client
            .post("/_arkret/self/applets/install")
            .header("idempotency-key", key)
            .json(body)
    };
    let installed = expect_json(
        send_install(&install_key, &install_request),
        reqwest::StatusCode::OK,
    )
    .await?;
    let install: AppletInstallResponseBody = serde_json::from_value(installed.clone())?;
    install.validate()?;
    let registration = accepted_full_view(&member.client, &registration_event.event_id).await?;
    let grant = accepted_full_view(&member.client, &grant_event.event_id).await?;
    ensure!(
        registration.event == registration_event
            && grant.event == grant_event
            && install.applet_id == service.package.applet_id
            && install.service_id == *service.service_id()
            && install.registration_event_ref == registration.event.event_id
            && install.registration_epoch == service.package.registration_epoch
            && install.capability_grant_refs
                == vec![arkret_wire::GrantId::from_event_id(&grant.event.event_id)],
        "install changed its submitted originals or exact source"
    );
    crate::scenarios::call_recording_live::verify_owned_originals(
        &member,
        &[&registration, &grant],
    )
    .await?;
    let installed_rows = originals(database, &realm, &install.applet_id).await?;
    require_original(&installed_rows, &registration)?;
    require_original(&installed_rows, &grant)?;
    ensure!(
        installed_rows["committed"]
            .as_array()
            .context("installed commits absent")?
            .len()
            == before["committed"]
                .as_array()
                .context("before commits absent")?
                .len()
                + 2
            && installed_rows["events"]
                .as_array()
                .context("installed events absent")?
                .len()
                == before["events"]
                    .as_array()
                    .context("before events absent")?
                    .len()
                    + 2,
        "installation accepted or queued an unexpected extra Event"
    );
    let record = &only(&installed_rows, "installations")?["record"];
    let source = only(&installed_rows, "sources")?;
    ensure!(
        record["effective_scope"] == json!(ScopeRef::realm(realm.clone()))
            && record["owner_actor_id"] == json!(member.actor)
            && record["target_station_id"] == json!(deployment.station.service_id())
            && record["install_body_digest"]
                == arkret_canonical::canonical_sha256(&install_request)?,
        "stored installation does not bind the exact authenticated request"
    );
    ensure!(
        record["install_handle"] == install.install_handle
            && record["status"] == "installed"
            && source["install_handle"] == install.install_handle
            && source["grant_id"] == json!(install.capability_grant_refs[0])
            && source["registration_event_ref"] == json!(registration.event.event_id)
            && only(&installed_rows, "grants")?["status"] == "active",
        "real installation/Grant did not freeze its exact instance/source"
    );
    let retained: arkret_models_applet::AppletInstallRequestBody =
        serde_json::from_slice(&original_bytes)?;
    let retry_key = InstallDispatch::Confirm.idempotency_key(&retained.plan_digest);
    ensure!(retry_key == install_key && same_install_originals(&install_request, &retained)?);
    let install_replay =
        expect_json(send_install(&retry_key, &retained), reqwest::StatusCode::OK).await?;
    let install_replay_rows = originals(database, &realm, &install.applet_id).await?;
    ensure!(
        install_replay == installed && install_replay_rows == installed_rows,
        "install exact replay changed its result or durable effects"
    );

    // A retained key binds the entire body. A fresh key can recover only
    // the identical signed originals of an installation still in force.
    let mut wrong_plan = install_request.clone();
    wrong_plan.plan_digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&"different plan")?)?;
    ensure!(!same_install_originals(&retained, &wrong_plan)?);
    let install_conflict = rejected(
        send_install(&install_key, &wrong_plan),
        "duplicate_conflict",
        None,
    )
    .await?;
    let recovery_key = InstallDispatch::RecoverReceipt.idempotency_key(&retained.plan_digest);
    ensure!(recovery_key != install_key);
    let recovered = expect_json(
        send_install(&recovery_key, &retained),
        reqwest::StatusCode::OK,
    )
    .await?;
    let recovered_rows = originals(database, &realm, &install.applet_id).await?;
    let mut prior = recovered_rows.clone();
    let slots = prior["idempotency"]
        .as_array_mut()
        .context("missing install key slots")?;
    let index = slots
        .iter()
        .position(|r| r["idempotency_key"] == recovery_key)
        .context("fresh key has no retained slot")?;
    let slot = slots.remove(index);
    ensure!(
        recovered == installed
            && prior == installed_rows
            && slot["response_body"] == installed
            && slot["response_status"] == 200
            && slot["request_hash"] == arkret_canonical::canonical_sha256(&install_request)?,
        "fresh-key recovery changed more than the replay slot"
    );

    // Re-author the registration so this is no longer an exact recovery.
    // Stale CAS must win over a bad plan. The current CAS must reach plan validation.
    let mut revision_errors = Vec::new();
    for (expected, reason) in [
        (None, "commit_revision_mismatch"),
        (
            Some(registration.commit.commit_id.clone()),
            "applet_install_plan_mismatch",
        ),
    ] {
        let mut attempt = wrong_plan.clone();
        let event = member
            .client
            .author_event(
                realm.as_str(),
                EventKind::AppletRegistration.as_str(),
                serde_json::to_value(
                    service
                        .package
                        .to_registration(&service.epoch_evidence, expected)?,
                )?,
            )
            .await?;
        ensure!(
            event.event_id != registration.event.event_id,
            "CAS probe reused accepted registration"
        );
        attempt.authoring_request_basis.registration_event = event;
        ensure!(!same_install_originals(&retained, &attempt)?);
        revision_errors.push(
            rejected(
                send_install(
                    &arkret_identifiers::new_prefixed_uuid7("ak:request:"),
                    &attempt,
                ),
                "failed_precondition",
                Some(reason),
            )
            .await?,
        );
        ensure!(
            originals(database, &realm, &install.applet_id).await? == recovered_rows,
            "rejected registration changed durable effects"
        );
    }

    let material_request = AppletAuthorityMaterialRequestBody {
        effective_scope: ScopeRef::realm(realm.clone()),
        grant_ids: install.capability_grant_refs.clone(),
    };
    let probe_request = AppletAuthorityMaterialRequestBody {
        effective_scope: material_request.effective_scope.clone(),
        grant_ids: Vec::new(),
    };
    let active = material(&service, &deployment.station, &material_request).await?;
    require_material(
        &active,
        &material_request,
        &install,
        &registration,
        &grant,
        true,
    )?;
    let active_probe = material(&service, &deployment.station, &probe_request).await?;
    active_probe.validate_for_request(&install.applet_id, &probe_request)?;
    ensure!(
        active_probe.service_id == install.service_id
            && active_probe.registration == active.registration
            && active_probe.current_binding == active.current_binding
            && active_probe.grant_events.is_empty()
            && active_probe.current_states.is_empty(),
        "installation probe substituted the active binding or disclosed grants"
    );
    ensure!(
        originals(database, &realm, &install.applet_id).await? == recovered_rows,
        "authority material read wrote business state"
    );
    // One syntactically valid but cryptographically false signature, with the
    // original canonical body and all source/target coordinates unchanged.
    use base64::Engine as _;
    let mut bad_request = service
        .authority_material_request(&deployment.station, &material_request)?
        .build()?;
    bad_request.headers_mut().insert(
        "signature",
        format!(
            "sig1=:{}:",
            base64::engine::general_purpose::STANDARD.encode([0u8; 64])
        )
        .parse()?,
    );
    let bad = deployment.station.http().execute(bad_request).await?;
    let bad_status = bad.status();
    let bad_body = bad.bytes().await?;
    let bad_problem: arkret_wire::Problem = serde_json::from_slice(&bad_body)?;
    ensure!(
        bad_status == reqwest::StatusCode::UNAUTHORIZED
            && bad_problem.error_code() == Some(arkret_wire::ErrorCode::SignatureInvalid)
            && bad_problem.diagnostic_code() == arkret_wire::ReasonCode::HTTP_SIGNATURE_INVALID,
        "material did not reject the invalid signature at its registered gate"
    );
    ensure!(
        originals(database, &realm, &install.applet_id).await? == recovered_rows,
        "invalid material signature changed business effects"
    );

    let revoke_preview_request = AppletRevokePreviewRequestBody {
        service_id: install.service_id.clone(),
        effective_scope: material_request.effective_scope.clone(),
        reason_code: arkret_wire::ReasonCode::from_wire("requested_by_admin"),
        revoke_mode: AppletRevokeMode::RevokeRuntimeOnly,
    };
    let revoke_path = format!("/_arkret/self/applets/{}/revoke", install.applet_id);
    let preview: AppletRevokePreviewResponseBody = serde_json::from_value(
        expect_json(
            member
                .client
                .post(&format!("{revoke_path}/preview"))
                .json(&revoke_preview_request),
            reqwest::StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        preview.revoke_plan.registration_event_id == registration.event.event_id
            && preview.revoke_plan.capability_revocations.len() == 1
            && preview.revoke_plan.membership_removals.is_empty()
            && preview.revoke_plan.widget_token_refs.is_empty(),
        "revoke preview did not select exactly the accepted Service parent"
    );
    let intent = &preview.revoke_plan.capability_revocations[0];
    ensure!(
        intent.grant_id == install.capability_grant_refs[0]
            && intent.expected_commit_id == grant.commit.commit_id
            && intent.registration_epoch == install.registration_epoch,
        "revoke preview changed the source or scalar current guard"
    );
    let after_revoke_preview = originals(database, &realm, &install.applet_id).await?;
    ensure!(
        after_revoke_preview == recovered_rows,
        "revoke preview wrote business authority"
    );
    // The installation issuer signs directly. Applet revoke submissions
    // allow only Grant IDs in authorization_ref, never the genesis Event ID
    // stamped by the generic author. Admission checks current authority.
    ensure!(
        member.client.controls_realm_authority_root(realm.as_str()),
        "expected a direct installation by the Realm controller"
    );
    let revoke_event = crate::harness::event_envelope_for_device(
        &member.client.actor,
        &member.client.device_id,
        deployment.station.service_id(),
        realm.as_str(),
        EventKind::CapabilityRevoke.as_str(),
        serde_json::to_value(CapabilityRevokePayload {
            grant_id: intent.grant_id.clone(),
            expected_commit_id: intent.expected_commit_id.clone(),
            reason: Some(intent.reason_code.as_str().to_owned()),
        })?,
    );
    let revoke_request = AppletRevokeRequestBody {
        revoke_plan_digest: arkret_wire::Hash::new(arkret_canonical::canonical_sha256(
            &preview.revoke_plan,
        )?)?,
        service_id: install.service_id.clone(),
        effective_scope: material_request.effective_scope.clone(),
        reason_code: revoke_preview_request.reason_code.clone(),
        revoke_mode: revoke_preview_request.revoke_mode,
        capability_revoke_events: vec![EventAdmissionSubmission::new(revoke_event.clone())],
        membership_state_events: Vec::new(),
    };
    revoke_request.validate_shape()?;
    let revoke_key = arkret_identifiers::new_prefixed_uuid7("ak:request:");
    let send_revoke = || {
        member
            .client
            .post(&revoke_path)
            .header("idempotency-key", &revoke_key)
            .json(&revoke_request)
    };
    let revoked = expect_json(send_revoke(), reqwest::StatusCode::OK).await?;
    let outcome: AppletRevokeResponseBody = serde_json::from_value(revoked.clone())?;
    let revoke = accepted_full_view(&member.client, &revoke_event.event_id).await?;
    outcome.validate_for_plan(&preview.revoke_plan, &revoke_request)?;
    ensure!(
        outcome.revoke_plan_digest == revoke_request.revoke_plan_digest
            && revoke.event == revoke_event
            && outcome
                .capability_revoke_commit_refs
                .iter()
                .any(|c| c.event_id == revoke.event.event_id
                    && c.commit_id == revoke.commit.commit_id
                    && c.stream_ref == revoke.commit.stream_ref
                    && c.stream_position == revoke.commit.stream_position),
        "revoke did not bind its unique real accepted Event/Commit"
    );
    crate::scenarios::call_recording_live::verify_owned_originals(&member, &[&revoke]).await?;
    let revoked_rows = originals(database, &realm, &install.applet_id).await?;
    for original in [&registration, &grant, &revoke] {
        require_original(&revoked_rows, original)?;
    }
    ensure!(
        revoked_rows["committed"]
            .as_array()
            .context("revoked commits absent")?
            .len()
            == installed_rows["committed"]
                .as_array()
                .context("installed commits absent")?
                .len()
                + 1
            && revoked_rows["events"]
                .as_array()
                .context("revoked events absent")?
                .len()
                == installed_rows["events"]
                    .as_array()
                    .context("installed events absent")?
                    .len()
                    + 1,
        "revocation accepted or queued an unexpected extra Event"
    );
    ensure!(
        only(&revoked_rows, "grants")?["status"] == "revoked"
            && only(&revoked_rows, "grants")?["current_commit_id"]
                == json!(revoke.commit.commit_id)
            && only(&revoked_rows, "installations")?["record"]["status"] == "revoked"
            && revoked_rows["sources"] == installed_rows["sources"],
        "revoke lost its original instance/source or failed to revoke current"
    );
    let inactive = material(&service, &deployment.station, &material_request).await?;
    require_material(
        &inactive,
        &material_request,
        &install,
        &registration,
        &grant,
        false,
    )?;
    let inactive_probe = material(&service, &deployment.station, &probe_request).await?;
    inactive_probe.validate_for_request(&install.applet_id, &probe_request)?;
    ensure!(
        inactive_probe.service_id == install.service_id
            && inactive_probe.current_binding == inactive.current_binding
            && inactive_probe.registration.is_none()
            && inactive_probe.grant_events.is_empty()
            && inactive_probe.current_states.is_empty(),
        "inactive probe disclosed registration or grant history"
    );
    let revoke_replay = expect_json(send_revoke(), reqwest::StatusCode::OK).await?;
    let mut changed = revoke_request.clone();
    changed.revoke_plan_digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&"different plan")?)?;
    // Rejected exchanges are outside the successful operation ledger.
    let changed_request = member
        .client
        .post(&revoke_path)
        .header("idempotency-key", &revoke_key)
        .json(&changed);
    let revoke_conflict = rejected(changed_request, "duplicate_conflict", None).await?;
    let after_fence = rejected(
        send_install(
            &InstallDispatch::RecoverReceipt.idempotency_key(&retained.plan_digest),
            &retained,
        ),
        "failed_precondition",
        Some("commit_revision_mismatch"),
    )
    .await?;
    let old_install_replay = expect_json(
        send_install(&install_key, &install_request),
        reqwest::StatusCode::OK,
    )
    .await?;
    let after_replays = originals(database, &realm, &install.applet_id).await?;
    ensure!(
        revoke_replay == revoked
            && old_install_replay == installed
            && after_replays == revoked_rows,
        "exact accepted replay changed outcome, debited twice or revived a fenced installation"
    );
    let still_inactive = material(&service, &deployment.station, &material_request).await?;
    require_material(
        &still_inactive,
        &material_request,
        &install,
        &registration,
        &grant,
        false,
    )?;
    ensure!(
        originals(database, &realm, &install.applet_id).await? == revoked_rows,
        "final audit read wrote business effects"
    );
    // An accepted key can still return its original receipt after revocation.
    // Transfer ownership, then retry that same key and body as the former owner.
    ensure!(
        expect_json(
            send_install(&recovery_key, &install_request),
            reqwest::StatusCode::OK
        )
        .await?
            == installed
    );
    use crate::scenarios::strand_watch_live::owner_transfer;
    let (_, revision) =
        owner_transfer::root(&member.client, &deployment.station, &realm, None).await?;
    let consent = owner_transfer::consent(&member.client, &successor.client, &realm, revision)?;
    let transfer = owner_transfer::event(&member.client, &consent).await?;
    let commit = crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &member.client,
        &member.account,
        member.device.as_str(),
        &transfer,
    )
    .await?;
    let transfer_view = accepted_full_view(&successor.client, &transfer.event_id).await?;
    ensure!(transfer_view.event == transfer && transfer_view.commit == commit);
    let transferred = originals(database, &realm, &install.applet_id).await?;
    require_original(&transferred, &transfer_view)?;
    let denied = rejected(
        send_install(&recovery_key, &install_request),
        "capability_denied",
        Some("applet_registration_unauthorized"),
    )
    .await?;
    let after_denial = originals(database, &realm, &install.applet_id).await?;
    ensure!(
        transferred == after_denial,
        "unauthorized replay modified authority"
    );
    Ok(
        json!({"realm_id":realm,"station_id":deployment.station.service_id(),"actor_id":member.actor,"service_resolution":resolution,"package":service.package,
        "install_request":install_request,"install_key":install_key,"installed":installed,
        "install_conflict":install_conflict,"recovery_key":recovery_key,"revision_errors":revision_errors,"after_fence":after_fence,"install_replay":install_replay,
        "active_probe":active_probe,"inactive_probe":inactive_probe,
        "transfer":transfer_view,"denied":denied,"registration":registration,"grant":grant,"material_request":material_request,"active":active,"invalid_material_signature":{"status":bad_status.as_u16(),"problem":bad_problem},"inactive":inactive,"still_inactive":still_inactive,
        "revoke_preview_request":revoke_preview_request,"revoke_preview":preview,"revoke_request":revoke_request,"revoke_key":revoke_key,
        "revoke_conflict":revoke_conflict,"revoke":revoke,"revoked":revoked,"revoke_replay":revoke_replay,"old_install_replay":old_install_replay,
        "snapshots":{"before":before,"after_preview":after_preview,"installed":installed_rows,"install_replay":install_replay_rows,
            "recovered":recovered_rows,"transferred":transferred,"after_denial":after_denial,"revoke_preview":after_revoke_preview,"revoked":revoked_rows,"after_replays":after_replays},
        "processes":[deployment.coauth.server.native_process_identity()?,deployment.station.native_process_identity()?]}),
    )
}

pub(super) async fn run() -> Result<()> {
    let (result, observations) = observe(crate::harness::heap_future(scenario)).await;
    retain_attempt("applet-installations", &observations)?;
    let mut artifact = result?;
    validate_exchange_schemas(&observations, &SCOPE)?;
    let originals = ["registration", "grant", "revoke", "transfer"]
        .into_iter()
        .map(|name| serde_json::from_value::<CommittedEventFullView>(artifact[name].clone()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    verify_native_station_commits(&observations, &originals)?;
    artifact["case"] = json!("applet_installations");
    artifact["scope"] = json!(SCOPE);
    artifact["observations"] = serde_json::to_value(observations)?;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("applet-installations.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}

//! Native Bot custody and a two-Station Applet configuration route.
use arkret_models_applet::*;
use arkret_wire::{
    ActorId, CapabilityActionId, Event, EventKind, RealmId, ScopeRef, ServiceOperationId,
};

use super::*;
use crate::harness::{ArkretServer, CanonicalJsonBody as _, expect_json};
use crate::scenarios::mls_lifecycle_live::{Member, accepted_full_view};

mod effects;
mod service;
use service::ManagedService;

const SCOPE: [&str; 4] = [
    "ak.self.applet.configuration.command.submit.v1",
    "ak.peer.applet.configuration.command.submit.v1",
    "ak.edge.applet.configuration.command.execute.v1",
    "ak.edge.applet.transaction.command.submit.v1",
];

fn verify_preview(
    service: &ManagedService,
    preview: &AppletManagedActorAuthoringRequest,
    install: &AppletInstallResponseBody,
    expected_scope: &ScopeRef,
    registration: &Event,
    grant: &Event,
) -> Result<()> {
    preview.validate_bindings()?;
    let basis = preview
        .basis
        .bot()
        .context("expected a Bot authoring preview")?;
    ensure!(
        basis.applet_id == install.applet_id
            && &basis.effective_scope == expected_scope
            && basis.registration_event_ref == registration.event_id
            && basis.authorization_ref == arkret_wire::GrantId::from_event_id(&grant.event_id)
            && basis.registration_epoch_evidence == service.epoch
            && Some(&basis.package_digest) == service.package.package_digest.as_ref()
            && preview.basis.service_id() == &service.package.service_id
            && preview.governance_station_id == service.governor_resolution.service_id,
        "preview substituted another installation, epoch, original grant or governor"
    );
    let key = effects::resolution_key(
        &service.governor_resolution,
        &preview.proof.verification_method,
        preview.proof.created_at,
    )?;
    arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
        &preview.proof_binding_bytes()?,
        &preview.proof.signature,
        &key,
    )?;
    Ok(())
}

async fn configure(
    member: &Member,
    service: &ManagedService,
    body: &AppletConfigurationRequestBody,
) -> Result<Value> {
    expect_json(
        member
            .client
            .post(&format!(
                "/_arkret/self/applets/{}/configurations",
                service.package.applet_id
            ))
            .header("idempotency-key", body.intent.request_id.as_str())
            .canonical_json(body)?,
        reqwest::StatusCode::OK,
    )
    .await
}

#[derive(Clone, Copy)]
enum Checks {
    SignedPreviews,
    Full,
}

async fn scenario(checks: Checks) -> Result<(Value, NativeOperationObservations)> {
    // Both cases can run together. Station labels also select the signing
    // material and the per-process log paths in the native harness.
    let (governor_label, account_label) = match checks {
        Checks::Full => ("native-managed-governor", "native-managed-account"),
        Checks::SignedPreviews => ("native-preview-governor", "native-preview-account"),
    };
    let mut governor = crate::harness::heap_future(|| {
        crate::harness::deployment::actual_agent_deployment(governor_label)
    })
    .await?;
    let mut account_station = crate::harness::heap_future(|| {
        crate::harness::deployment::actual_agent_deployment(account_label)
    })
    .await?;
    ensure!(
        governor.station.service_id() != account_station.station.service_id()
            && governor.station.owned_database_url()
                != account_station.station.owned_database_url(),
        "management requires independent Account and Realm authorities/storage"
    );
    let relay = governor.station.install_service_route_relay().await?;
    governor
        .station
        .restart_with_federation_mesh(&[account_station.station.url("")])
        .await?;
    account_station
        .station
        .restart_with_federation_mesh(&[governor.station.url("")])
        .await?;
    let owner =
        super::mls_interop::member(governor.controller.clone(), governor.station.service_id())?;
    let administrator = super::mls_interop::member(
        account_station.controller.clone(),
        account_station.station.service_id(),
    )?;
    let realm: RealmId = crate::scenarios::human_device_producer_live::create_realm_with_join_rule(
        &owner.client,
        "Native managed Applet",
        "public",
        &[&governor.station, &account_station.station],
    )
    .await?
    .parse()?;
    crate::scenarios::human_device_producer_live::prepare_join(
        &administrator.client,
        realm.as_str(),
        &governor.station,
        &arkret_identifiers::new_prefixed_uuid7("ak:request:"),
        arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent::MemberJoin,
    )
    .await?;
    let join = administrator
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            crate::scenarios::human_device_producer_live::membership_payload(
                realm.as_str(),
                administrator.account.clone(),
                arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Join,
                "native configuration administrator",
            )?,
        )
        .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &administrator.client,
        &administrator.account,
        administrator.device.as_str(),
        &join,
    )
    .await?;
    let mut permissions = Vec::new();
    for member in [&owner, &administrator] {
        let grant = crate::scenarios::human_device_producer_live::grant_realm_actions(
            &owner.client,
            &governor.station,
            realm.as_str(),
            &member.account,
            &[
                CapabilityActionId::REALM_ADMIN,
                CapabilityActionId::MESSAGE_CREATE,
            ],
        )
        .await?;
        permissions.push(accepted_full_view(&owner.client, &grant.event_ref).await?);
    }
    let mut service = ManagedService::start(&governor).await?;
    let (installed, registration_event, grant_event) =
        service.install(&governor.station, &owner, &realm).await?;
    let registration = accepted_full_view(&owner.client, &registration_event.event_id).await?;
    let grant = accepted_full_view(&owner.client, &grant_event.event_id).await?;
    ensure!(
        registration.event == registration_event && grant.event == grant_event,
        "installation rewrote producer originals"
    );
    // This scenario requested a Realm installation. Bind that exact request
    // scope to its accepted grant, rather than inventing a response mirror.
    let effective_scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let original_grant: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
        serde_json::from_value(serde_json::to_value(&grant.event.payload)?)?;
    ensure!(
        installed.applet_id == service.package.applet_id
            && installed.registration_event_ref == registration.event.event_id
            && installed.registration_epoch
                == service.package.compute_registration_epoch(&service.epoch)?
            && installed
                .capability_grant_refs
                .contains(&arkret_wire::GrantId::from_event_id(&grant.event.event_id))
            && matches!(
                &original_grant.grant.subject,
                arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(
                    ActorId::Service { service_id }
                ) if service_id == &installed.service_id
            )
            && original_grant
                .grant
                .resources
                .iter()
                .any(|resource| resource.is_exact_scope(&effective_scope)),
        "accepted registration/grant does not bind this exact requested installation"
    );
    let before_previews =
        effects::snapshot(&governor.station, &realm, &installed.applet_id).await?;
    for original in [&registration, &grant] {
        effects::verify_commit(&service.governor_resolution, original)?;
    }
    let retired = administrator
        .client
        .post(&format!(
            "/_arkret/self/applets/{}/bots/provision/prepare",
            installed.applet_id
        ))
        .json(&json!({}))
        .send()
        .await?;
    ensure!(
        retired.status() == reqwest::StatusCode::NOT_FOUND,
        "retired bot preparation route remains callable"
    );
    let after_previews = effects::snapshot(&governor.station, &realm, &installed.applet_id).await?;
    ensure!(
        before_previews == after_previews,
        "retired route produced effects"
    );
    let mut configuration = AppletConfigurationRequestBody {
        command: AppletConfigurationCommand::Recover,
        intent: AppletConfigurationIntent {
            request_id: arkret_identifiers::new_prefixed_uuid7("ak:request:").parse()?,
            service_id: installed.service_id.clone(),
            effective_scope: effective_scope.clone(),
            selection: AppletConfigurationSelection::NewBot {
                display_name: Some("Native configured Bot".into()),
            },
        },
        approval_signatures: None,
    };
    let not_started = configure(&administrator, &service, &configuration).await?;
    ensure!(
        serde_json::from_value::<AppletConfigurationResponseBody>(not_started.clone())?
            .admission_status
            == AppletConfigurationAdmissionStatus::NotStarted,
        "Recover manufactured a prior configuration"
    );
    configuration.command = AppletConfigurationCommand::Configure;
    let configured = configure(&administrator, &service, &configuration).await?;
    let outcome: AppletConfigurationResponseBody = serde_json::from_value(configured.clone())?;
    ensure!(
        outcome.admission_status == AppletConfigurationAdmissionStatus::Accepted
            && outcome.request_id == configuration.intent.request_id,
        "native A-to-G-to-S configuration was not accepted"
    );
    let source = outcome
        .source_response_body
        .as_ref()
        .context("actual source response absent")?;
    let bot_event = source
        .create_event
        .as_deref()
        .context("original configuration creation absent")?
        .clone();
    effects::verify_creation(&service, &bot_event)?;
    let completed = effects::wait_delivered(
        &governor.station,
        &realm,
        &installed.applet_id,
        &[&bot_event],
    )
    .await?;
    let bot_committed = effects::delivered_original(&service, &bot_event, &completed)?;
    let replay = configure(&administrator, &service, &configuration).await?;
    ensure!(
        replay == configured,
        "exact configuration replay changed the retained source outcome"
    );
    configuration.command = AppletConfigurationCommand::Recover;
    let recover = configure(&administrator, &service, &configuration).await?;
    ensure!(
        recover == configured,
        "Recover changed the exact accepted original outcome"
    );
    let before_conflict =
        effects::snapshot(&governor.station, &realm, &installed.applet_id).await?;
    let mut changed = configuration.clone();
    changed.command = AppletConfigurationCommand::Configure;
    changed.intent.selection = AppletConfigurationSelection::NewBot {
        display_name: Some("A different immutable intent".into()),
    };
    let response = administrator
        .client
        .post(&format!(
            "/_arkret/self/applets/{}/configurations",
            installed.applet_id
        ))
        .header("idempotency-key", changed.intent.request_id.as_str())
        .canonical_json(&changed)?
        .send()
        .await?;
    let conflict_status = response.status().as_u16();
    let conflict: Value = response.json().await?;
    ensure!(
        conflict_status == 409,
        "same RequestId accepted another intent: {conflict_status} {conflict}"
    );
    let after_conflict = effects::snapshot(&governor.station, &realm, &installed.applet_id).await?;
    ensure!(
        before_conflict == after_conflict,
        "replay/conflict changed canonical/current/quota/installation effects"
    );
    effects::same_canonical(&completed, &after_conflict)?;
    let mut additional = NativeOperationObservations::default();
    for observed in service.host.observations()? {
        additional.exchanges.extend(observed.exchanges);
    }
    additional
        .exchanges
        .extend(relay.operation_observations().exchanges);
    let source_value = serde_json::to_value(source)?;
    let source_execution: AppletConfigurationExecutionRequestBody = serde_json::from_value(
        additional
            .exchanges
            .iter()
            .find(|row| {
                row.operation_id.as_str() == SCOPE[2]
                    && row.request_body["command"] == "configure"
                    && row.response_body == source_value
            })
            .context("actual G-to-S execution source exchange absent")?
            .request_body
            .clone(),
    )?;
    source.validate_for(&source_execution.intent)?;
    let inline = source_execution
        .authoring_request
        .as_ref()
        .context("missing signed inline Bot request")?;
    verify_preview(
        &service,
        inline,
        &installed,
        &effective_scope,
        &registration_event,
        &grant_event,
    )?;
    let candidate: RealmActorCreatePayload =
        serde_json::from_value(serde_json::json!(bot_event.payload))?;
    ensure!(
        inline
            .basis
            .bot()
            .is_some_and(|basis| basis.request_id == configuration.intent.request_id)
            && candidate.request_id == configuration.intent.request_id,
        "inline authoring request mismatch"
    );
    if matches!(checks, Checks::SignedPreviews) {
        return Ok((
            json!({"installed":installed,"registration":registration,"grant":grant,"source_execution":source_execution,"configured":configured,"replay":replay}),
            additional,
        ));
    }
    arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
        &source.signature_payload()?,
        &source.proof.signature,
        &effects::resolution_key(
            &service.identity.resolution,
            &source.proof.verification_method,
            source.evaluated_at,
        )?,
    )?;
    let cold = service.cold_restart(&governor.station).await?;
    effects::require_cold_originals(&cold, &[&bot_committed])?;
    let (cold_source_request, cold_source_response) = service
        .replay_source(&governor.station, &source_execution)
        .await?;
    ensure!(
        serde_json::to_value(&cold_source_response)? == source_value,
        "cold S did not retain the exact signed source response"
    );
    let cold_recover = configure(&administrator, &service, &configuration).await?;
    ensure!(
        cold_recover == configured,
        "cold recovery changed source bytes, proof, timestamp or accepted references"
    );
    let after_cold_recover =
        effects::snapshot(&governor.station, &realm, &installed.applet_id).await?;
    ensure!(
        after_cold_recover == after_conflict,
        "cold recovery changed settled governor effects"
    );
    let source_process = service.host.identity()?;
    for observed in service.host.observations()? {
        additional.exchanges.extend(observed.exchanges);
    }
    let originals = vec![registration.clone(), grant.clone(), bot_committed.clone()];
    let artifact = json!({"realm_id":realm,"governor":governor.station.service_id(),"account_station":account_station.station.service_id(),"administrator":administrator.actor,
        "package":service.package,"service_resolution":service.identity.resolution,"governor_resolution":service.governor_resolution,"installed":installed,"registration":registration,"grant":grant,"permissions":permissions,"originals":originals,
        "configuration_request":configuration,"source_execution":source_execution,"not_started":not_started,"configured":configured,"replay":replay,"recover":recover,"bot_committed":bot_committed,"conflict":{"status":conflict_status,"problem":conflict},"cold":cold,"cold_recover":cold_recover,"cold_source_request":cold_source_request,"cold_source_response":cold_source_response,
        "snapshots":{"before_previews":before_previews,"after_previews":after_previews,"completed":completed,"before_conflict":before_conflict,"after_conflict":after_conflict,"after_cold_recover":after_cold_recover},
        "processes":[governor.coauth.server.native_process_identity()?,governor.station.native_process_identity()?,account_station.coauth.server.native_process_identity()?,account_station.station.native_process_identity()?,source_process]});
    Ok((artifact, additional))
}

pub(super) async fn signed_previews() -> Result<()> {
    let (result, observations) = observe(crate::harness::heap_future(|| {
        scenario(Checks::SignedPreviews)
    }))
    .await;
    retain_attempt("applet-managed-signed-previews", &observations)?;
    let (artifact, additional) = result?;
    let mut observations = observations;
    observations.exchanges.extend(additional.exchanges);
    validate_exchange_schemas(&observations, &SCOPE)?;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("applet-managed-signed-previews.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    Ok(())
}

pub(super) async fn run() -> Result<()> {
    let (result, mut observations) =
        observe(crate::harness::heap_future(|| scenario(Checks::Full))).await;
    let (mut artifact, additional) = match result {
        Ok(value) => value,
        Err(error) => {
            retain_attempt("applet-managed-configuration", &observations)?;
            return Err(error);
        }
    };
    observations.exchanges.extend(additional.exchanges);
    retain_attempt("applet-managed-configuration", &observations)?;
    validate_exchange_schemas(&observations, &SCOPE)?;
    verify_native_issuer_bindings(&observations)?;
    let resolution = serde_json::from_value(artifact["governor_resolution"].clone())?;
    for original in artifact["originals"]
        .as_array()
        .context("native creation originals absent")?
    {
        effects::verify_commit(&resolution, &serde_json::from_value(original.clone())?)?;
    }
    artifact["case"] = json!("applet_managed_configuration");
    artifact["scope"] = json!(SCOPE);
    artifact["observations"] = serde_json::to_value(observations)?;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("applet-managed-configuration.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}

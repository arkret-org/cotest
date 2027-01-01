use anyhow::Result;
use arkret_models_collaboration::objects::media::{MediaIceConfigurationRequestBody, MediaIceMode};
use arkret_models_kernel::governance::authorization::EffectiveGrantSnapshot;
use arkret_push::{PushKey, PushRegisterDeviceIntent, PushUnregisterDeviceIntent};
use arkret_wire::{AccountId, ActorId, DeviceId, DidCoreId, RealmId};
use reqwest::StatusCode;

use crate::harness::{
    CanonicalJsonBody, TestActorClient, actor_core_id, expect_api_error, expect_json, expect_status,
};
use crate::scenarios::identity_test_support::{
    actor_did_for_service_did, spawn_with_standard_grant_authority,
};

pub async fn authz_grant_lifecycle_and_audit_work() -> Result<()> {
    let station = spawn_with_standard_grant_authority("authz-grants", &[]).await?;
    let server = &station.server;
    let alice_actor = actor_did_for_service_did(server.service_did(), "authz-alice")?;
    // Alice authors Realm Events, which needs her Standard SessionGrant.
    let alice = station.standard_grant_client(
        &server
            .demo_client(
                &alice_actor,
                "ak:device:01904100-0000-7000-8000-a11ce0000001",
            )
            .await?,
    )?;
    let _presence_realm = alice.create_realm("Presence Policy Realm").await?;
    let bob_did = actor_did_for_service_did(server.service_did(), "authz-bob")?;
    // Bob authors his own `ak.invite.accept`, which needs his Standard
    // SessionGrant.
    let bob = station.standard_grant_client(
        &server
            .register_client(
                &bob_did,
                "@bob-authz",
                "ak:device:01904100-0000-7000-8000-0000000000b0",
            )
            .await?,
    )?;
    let bob_core_id = actor_core_id(&bob.actor)?;
    let realm_id = alice.create_realm("Grant Lifecycle Realm").await?;

    assert!(effective_grants(&bob, &realm_id).await?.grants.is_empty());

    let (manage_grant_id, manage_grant) = alice
        .grant_realm_actions_to(&realm_id, &bob.actor, &["ak.realm.admin"])
        .await?;
    assert_eq!(manage_grant["status"], "committed");

    // Grant admission does not inspect Bob's display classification. A
    // high-risk Realm admin grant may be indefinite, while the broadcast
    // action's registry entry requires a finite global grant lifetime for
    // every subject.
    let issued_at = arkret_canonical::Timestamp::now();
    let mut broadcast_grant = serde_json::json!({
        "schema": "ak.schema.capability.v1",
        "realm_id": realm_id,
        "issuer_actor_id": account_actor(&alice, &actor_core_id(&alice.actor)?)?,
        "subject": account_actor(&bob, &bob_core_id)?,
        "actions": ["ak.message.mention.broadcast"],
        "resources": [{"kind":"realm", "realm_id":realm_id}],
        "constraints": [{
            "constraint_kind":"quota",
            "constraint_subkind":"rate",
            "effect":"allow",
            "max_operation_count":5,
            "period":"PT1H",
            "constraint_scope":"per_realm"
        }],
        "issuer_authority_refs": [{
            "kind":"realm_root",
            "realm_id":realm_id,
            "authority_event_id": RealmId::new(realm_id.clone())?.event_id(),
            "authority_generation":"0"
        }],
        "issued_at": issued_at.utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
    });
    let missing_expiry = alice
        .author_event(
            &realm_id,
            arkret_wire::EventKind::CapabilityGrant.as_str(),
            serde_json::json!({"grant": broadcast_grant.clone()}),
        )
        .await?;
    expect_api_error(
        alice
            .post("/_arkret/self/events")
            .json(&crate::publication::initial_submission(missing_expiry, "")?),
        StatusCode::CONFLICT,
        "failed_precondition",
    )
    .await?;
    broadcast_grant["constraints"]
        .as_array_mut()
        .expect("broadcast grant constraints")
        .push(serde_json::json!({
            "constraint_kind":"temporal",
            "effect":"allow",
            "expires_at": (issued_at + jiff::SignedDuration::from_hours(24))
                .utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
        }));
    let broadcast = alice
        .submit_event(
            &realm_id,
            arkret_wire::EventKind::CapabilityGrant.as_str(),
            serde_json::json!({"grant": broadcast_grant}),
        )
        .await?;
    assert_eq!(broadcast["status"], "committed");

    let subject_actor_id = account_actor(&bob, &bob_core_id)?;
    let effective_grants_body = expect_json(
        alice
            .post("/_arkret/self/authz/effective-grants/resolve")
            .canonical_json(&grant_selection(&realm_id, Some(subject_actor_id))?)?,
        StatusCode::OK,
    )
    .await?;
    let effective_list: EffectiveGrantSnapshot =
        serde_json::from_value(effective_grants_body.clone())?;
    assert!(
        effective_list
            .grants
            .iter()
            .any(|row| row.grant.id.as_str() == manage_grant_id.as_str()),
        "effective grants did not include the committed manage grant: {effective_grants_body}"
    );

    expect_api_error(
        alice
            .post("/_arkret/self/authz/effective-grants/resolve")
            .canonical_json(&arkret_test_kit::wire_negative_from_sdk(
                &grant_selection(&realm_id, None)?,
                |body| body["subject"] = serde_json::json!(bob_core_id),
            )?)?,
        StatusCode::BAD_REQUEST,
        "param_invalid",
    )
    .await?;

    let wrong_subject = ActorId::account(AccountId::new(
        DidCoreId::new(bob_core_id.clone())?,
        DidCoreId::new("ak:did_core:web:other-principal.example")?,
    ));
    let wrong_authority = expect_json(
        alice
            .post("/_arkret/self/authz/effective-grants/resolve")
            .canonical_json(&grant_selection(&realm_id, Some(wrong_subject))?)?,
        StatusCode::OK,
    )
    .await?;
    assert!(
        wrong_authority["grants"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "wrong authority pair leaked grants: {wrong_authority}"
    );

    alice.add_member(&realm_id, &bob).await?;
    let scoped = effective_grants(&bob, &realm_id).await?;
    assert!(
        scoped
            .grants
            .iter()
            .any(|row| row.grant.id.as_str() == manage_grant_id.as_str())
    );
    assert!(!scoped.grants.iter().any(|row| {
        row.grant
            .actions
            .iter()
            .any(|action| action == "ak.message.create")
    }));

    let revoked_manage = alice
        .revoke_realm_grant(&realm_id, &manage_grant_id)
        .await?;
    assert_eq!(revoked_manage["status"], "committed");

    let revoked = effective_grants(&bob, &realm_id).await?;
    assert!(
        !revoked
            .grants
            .iter()
            .any(|row| row.grant.id.as_str() == manage_grant_id.as_str())
    );

    Ok(())
}

fn grant_selection(
    realm: &str,
    subject_actor_id: Option<ActorId>,
) -> Result<arkret_wire::EffectiveGrantsRequestBody> {
    Ok(arkret_wire::EffectiveGrantsRequestBody {
        realm_id: RealmId::new(realm.to_owned())?,
        subject_actor_id,
        evaluation_at: None,
        cursor: None,
        limit: None,
    })
}

pub(crate) async fn effective_grants(
    client: &TestActorClient,
    realm_id: &str,
) -> Result<EffectiveGrantSnapshot> {
    let result = expect_json(
        client
            .post("/_arkret/self/authz/effective-grants/resolve")
            .canonical_json(&grant_selection(realm_id, None)?)?,
        StatusCode::OK,
    )
    .await?;
    Ok(serde_json::from_value(result)?)
}

pub async fn push_and_ice_contracts_work() -> Result<()> {
    let deployment = crate::harness::deployment::actual_agent_deployment("presence-policy").await?;
    let alice = &deployment.controller;
    // client-sync.md: the account subscribe surface is read-only — there is no
    // `set_presence` subscribe parameter, and the stream carries no presence at
    // all in v1. Presence rides the encrypted Signal rail
    // (`profiles-presence.md` §3.1), whose plaintext the Sync Service may not
    // decrypt, aggregate or project (§3.3); the receiver-side contract is
    // covered by `conformance::presence_signal`. An authenticated caller that
    // names the parameter is refused instead of having it silently ignored.
    expect_api_error(
        alice
            .post("/_arkret/self/account/subscribe")
            .canonical_json(
                &arkret_test_kit::wire_negative_from_sdk(
                    &arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeParameters {
                        catchup: Some(true),
                        ..Default::default()
                    },
                    |body| body["set_presence"] = serde_json::json!("online"),
                )?,
            )?,
        StatusCode::BAD_REQUEST,
        "param_invalid",
    )
    .await?;

    // push-notifications.md §3.3: a bare `push_gateway_url` never establishes
    // trust. This Station has onboarded no public Gateway, so registration
    // fails closed with the operation's registered `push_gateway_unreachable`
    // and installs nothing; §3.2 unregistration of the same device is then
    // the idempotent 204. The onboarded-Gateway success path belongs to the
    // joint registration handoff run, which supplies a live Gateway.
    let refused = expect_api_error(
        alice
            .post("/_arkret/edge/push/device-registrations/register")
            .json(
                &alice
                    .signed_push_registration(
                        PushRegisterDeviceIntent {
                            request_id: arkret_wire::RequestId::new(format!(
                                "ak:request:{}",
                                uuid::Uuid::now_v7()
                            ))?,
                            push_gateway_url: "https://push.example".to_owned(),
                            push_key: PushKey::new("opaque").map_err(anyhow::Error::msg)?,
                            platform: Some("desktop".to_owned()),
                            app_id: Some("inkson".to_owned()),
                            visible_notification_opt_in: Some(false),
                        },
                        &arkret_wire::DidCoreId::new("ak:did_core:web:push.example")?,
                        0,
                    )
                    .await?,
            ),
        StatusCode::SERVICE_UNAVAILABLE,
        "push_gateway_unreachable",
    )
    .await?;
    assert!(
        !serde_json::to_string(&refused)?.contains("opaque"),
        "a refused registration must not echo the provider route: {refused:?}"
    );

    expect_status(
        alice
            .post("/_arkret/edge/push/device-registrations/unregister")
            .json(
                &alice
                    .signed_push_revocation(
                        PushUnregisterDeviceIntent {
                            push_registration_handle: arkret_push::PushRegistrationId::new(
                                "registration-never-installed",
                            )
                            .map_err(anyhow::Error::msg)?,
                        },
                        &format!("gateway:{}", "0".repeat(64)),
                        0,
                    )
                    .await?,
            ),
        StatusCode::NO_CONTENT,
    )
    .await?;

    let media_realm_id = alice.create_realm("Presence Media Realm").await?;

    let ice = expect_json(
        alice
            .post("/_arkret/self/calls/ice-configurations/resolve")
            .json(&MediaIceConfigurationRequestBody {
                scope_ref: arkret_wire::ScopeRef::realm(RealmId::new(media_realm_id)?),
                call_id: arkret_wire::CallId::new(
                    "ak:call:AbhvODyrIRCskAIoS9IXLjMfD-Zsr8lwDpiCU_zLR4it",
                )?,
                actor_id: ActorId::account(deployment.account.clone()),
                endpoint: arkret_wire::EndpointId::Device {
                    device_id: DeviceId::new(alice.device_id.clone())?,
                },
                mode: MediaIceMode::P2p,
            }),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(
        ice["actor_id"],
        serde_json::to_value(ActorId::account(deployment.account.clone()))?
    );
    assert!(ice["ice_servers"].is_array());
    assert!(ice["signature"].is_object());

    Ok(())
}

fn account_actor(client: &TestActorClient, principal_id: &str) -> Result<ActorId> {
    Ok(ActorId::account(AccountId::new(
        DidCoreId::new(principal_id)?,
        DidCoreId::new(client.service_id().to_owned())?,
    )))
}

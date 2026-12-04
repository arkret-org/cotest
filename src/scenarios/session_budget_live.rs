//! Local Realm submission across independently restarted Station and issuer processes.
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use arkret_models_collaboration::session_grants::{SessionBudgetCheck, SessionBudgetOperation};
use serde_json::json;

use super::_helpers::canonical_api::CanonicalApiFixture;
use super::_helpers::native_account::NativeAccountProvisioner;
use super::agent_runtime_live::coauth_session_evidence::actual_agent_deployment;
use crate::harness::ClientSession;

pub(super) async fn observation(
    http: &reqwest::Client,
    issuer: &str,
    operation: &SessionBudgetOperation,
) -> Result<chrono::DateTime<chrono::Utc>> {
    let check = http
        .post(format!("{issuer}{}", SessionBudgetOperation::CHECK_PATH))
        .bearer_auth("cotest-real-agent-session")
        .json(operation)
        .send()
        .await?
        .error_for_status()?
        .json::<SessionBudgetCheck>()
        .await?;
    let SessionBudgetCheck::Current {
        started_at,
        operation: bound,
        ..
    } = check
    else {
        anyhow::bail!("issuer did not return current budget history")
    };
    ensure!(&bound == operation, "issuer returned another operation");
    Ok(started_at)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires owned Coland and Coauth binaries, PostgreSQL and product onboarding"]
async fn session_budget_survives_live_issuer_refresh_and_station_restart() -> Result<()> {
    let deployment = actual_agent_deployment("session-budget").await?;
    let (member, account) = NativeAccountProvisioner::new(&deployment)
        .provision(
            &deployment.station,
            "budget-member",
            "ak:device:01904100-0000-7000-8000-00000000aade",
        )
        .await?;
    let mut issuer = deployment.coauth;
    let issuer_url = issuer.base_url().to_string();
    let http = deployment.http.clone();
    let mut fixture = CanonicalApiFixture::from_owned(
        deployment.station,
        deployment.controller,
        deployment.http,
        deployment.endpoints,
        deployment.oidc_client_id,
    );
    let owner = &fixture.client;
    let realm = owner.create_realm("Budgeted messages").await?;
    let strand = owner.default_strand_id(&realm)?;
    owner.add_member(&realm, &member).await?;
    let actions = ["ak.message.create"];
    let limits = serde_json::from_value(json!({
        "constraint_kind": "temporal",
        "effect": "allow",
        "max_session_duration": "PT2H",
        "evaluation_class": "external",
    }))?;
    let (grant, _) = owner
        .grant_realm_actions_with_constraints_to(&realm, &member.actor, &actions, vec![limits])
        .await?;
    member.remember_grant(&realm, &grant, &actions);
    let closed_realm = owner.create_realm("Zero session budget").await?;
    let closed_strand = owner.default_strand_id(&closed_realm)?;
    owner.add_member(&closed_realm, &member).await?;
    let (zero, _) = fixture
        .client
        .grant_realm_actions_with_constraints_to(
            &closed_realm,
            &member.actor,
            &actions,
            vec![serde_json::from_value(
                json!({"constraint_kind":"temporal","effect":"allow",
            "max_session_duration":"PT0S","evaluation_class":"external"}),
            )?],
        )
        .await?;
    member.remember_grant(&closed_realm, &zero, &actions);
    let timed_realm = fixture
        .client
        .create_realm("Original grant deadline")
        .await?;
    let timed_strand = fixture.client.default_strand_id(&timed_realm)?;
    fixture.client.add_member(&timed_realm, &member).await?;
    let payload = |body| crate::harness::message_create_text_payload(&strand, body);
    let event = member
        .author_event(&realm, "ak.message.create", payload("first")?)
        .await?;
    let original = member
        .sdk()
        .own_station_result_client()?
        .context("native member grant")?
        .session()?
        .grant_ref()
        .clone();
    let mut operation = SessionBudgetOperation {
        grant: original,
        audience_id: account.station_id.clone(),
        account_id: account,
        event_id: event.event_id.clone(),
        event_kind: event.kind.clone(),
    };
    let start = observation(&http, &issuer_url, &operation).await?;
    member.submit_authored_event(&event).await?;
    ensure!(observation(&http, &issuer_url, &operation).await? == start);
    member.submit_authored_event(&event).await?;
    issuer.kill_immediately()?;
    issuer.restart_same_config().await?;
    fixture.server.restart_external_process().await?;
    issuer
        .wait_for_owning_station(Duration::from_secs(60))
        .await?;
    ensure!(
        observation(&http, &issuer_url, &operation).await? == start,
        "restart or replay reset anchors"
    );
    let fresh = fixture
        .refresh_for_device(&member)
        .await
        .context("refresh the presenting device session")?;
    operation.grant.id = fresh.session_grant_id.clone();
    ensure!(
        observation(&http, &issuer_url, &operation).await? == start,
        "refresh reset anchors"
    );
    let ClientSession::Canonical { signing_key, .. } = member.session() else {
        anyhow::bail!("missing holder key")
    };
    let refreshed = ClientSession::Canonical {
        grant: fresh.session_grant.as_str().to_owned(),
        signing_key: signing_key.clone(),
    };
    let station_http = fixture.server.http();
    let send = |event: &arkret_wire::Event| -> Result<_> {
        let request = crate::publication::initial_submission(event.clone(), "")?;
        refreshed.authorize(
            station_http
                .post(member.url("/_arkret/self/events"))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(arkret_canonical::canonical_json_bytes(&request)?),
        )
    };
    let after = member
        .author_event(&realm, "ak.message.create", payload("after refresh")?)
        .await?;
    let response = send(&after)?.send().await?;
    let status = response.status();
    if !status.is_success() {
        anyhow::bail!(
            "refreshed message returned {status}: {}",
            response.text().await?
        );
    }
    let closed = member
        .author_event(
            &closed_realm,
            "ak.message.create",
            crate::harness::message_create_text_payload(&closed_strand, "expired")?,
        )
        .await?;
    let rejected = send(&closed)?.send().await?;
    ensure!(
        !rejected.status().is_success() && rejected.text().await?.contains("capability_denied"),
        "zero budget did not return a capability denial"
    );
    let (independent, _) = fixture
        .client
        .grant_realm_actions_to(&closed_realm, &member.actor, &actions)
        .await?;
    member.remember_grant(&closed_realm, &independent, &actions);
    let allowed = member
        .author_event(
            &closed_realm,
            "ak.message.create",
            crate::harness::message_create_text_payload(&closed_strand, "independent grant")?,
        )
        .await?;
    let accepted = send(&allowed)?.send().await?;
    ensure!(
        accepted.status().is_success(),
        "independent grant returned {}",
        accepted.status()
    );
    let duration = serde_json::from_value(json!({"constraint_kind":"temporal","effect":"allow",
        "max_duration":"PT30S"}))?;
    let (timed, _) = fixture
        .client
        .grant_realm_actions_with_constraints_to(
            &timed_realm,
            &member.actor,
            &actions,
            vec![duration],
        )
        .await?;
    member.remember_grant(&timed_realm, &timed, &actions);
    let grant_id = arkret_wire::GrantId::new(timed)?;
    let grant_event = arkret_wire::EventId::from_token_bytes(grant_id.token_bytes())?;
    let accepted_at = fixture
        .client
        .sdk()
        .committed_event_get(&grant_event)
        .await?
        .commit()
        .committed_at;
    let timed_message = member
        .author_event(
            &timed_realm,
            "ak.message.create",
            crate::harness::message_create_text_payload(
                &timed_strand,
                "inside original grant window",
            )?,
        )
        .await?;
    ensure!(
        send(&timed_message)?.send().await?.status().is_success(),
        "live grant refused inside its original window"
    );
    ensure!(
        send(&timed_message)?.send().await?.status().is_success(),
        "replay of accepted message failed"
    );
    if let Ok(wait) = (accepted_at + chrono::Duration::seconds(30) - chrono::Utc::now()).to_std() {
        tokio::time::sleep(wait).await;
    }
    let at_end = member
        .author_event(
            &timed_realm,
            "ak.message.create",
            crate::harness::message_create_text_payload(
                &timed_strand,
                "after original grant deadline",
            )?,
        )
        .await?;
    let denied = send(&at_end)?.send().await?;
    ensure!(
        !denied.status().is_success() && denied.text().await?.contains("capability_denied"),
        "activity extended the original grant"
    );
    ensure!(
        observation(&http, &issuer_url, &operation).await? == start,
        "grant expiry changed the independent issuer session"
    );
    // End the presenting credential at its actual issuer, then exercise the
    // same Station and independent Realm permission with that terminal grant.
    let attempted = member
        .author_event(
            &closed_realm,
            "ak.message.create",
            crate::harness::message_create_text_payload(&closed_strand, "after issuer revoke")?,
        )
        .await?;
    let revoked = refreshed
        .authorize(
            http.post(format!(
                "{issuer_url}/_arkret/gate/account/session-grants/revoke"
            ))
            .header(
                "Arkret-Operation",
                "ak.gate.account.command.revoke_session.v1",
            )
            .json(&json!({})),
        )?
        .send()
        .await?;
    let status = revoked.status();
    if !status.is_success() {
        let problem = revoked.json::<serde_json::Value>().await?;
        anyhow::bail!(
            "issuer session revocation returned {status}: {}",
            problem["detail"]
        );
    }
    let terminal = http
        .post(format!(
            "{issuer_url}{}",
            SessionBudgetOperation::CHECK_PATH
        ))
        .bearer_auth("cotest-real-agent-session")
        .json(&operation)
        .send()
        .await?
        .error_for_status()?
        .json::<SessionBudgetCheck>()
        .await?;
    ensure!(
        matches!(terminal, SessionBudgetCheck::Inactive),
        "revoked credential retained a live session budget"
    );
    let result = send(&attempted)?.send().await?;
    ensure!(
        matches!(result.status().as_u16(), 401 | 403),
        "revoked credential still authenticated: {}",
        result.status()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires current COLAND_BIN and pre-2013 COTEST_PREVIOUS_COLAND_BIN"]
async fn retained_authority_path_can_delegate_after_binary_upgrade() -> Result<()> {
    let previous = std::fs::canonicalize(std::env::var("COTEST_PREVIOUS_COLAND_BIN")?)?;
    let replacement = std::fs::canonicalize(std::env::var("COLAND_BIN")?)?;
    ensure!(
        previous != replacement,
        "two different Coland builds required"
    );
    let mut deployment = actual_agent_deployment("authority-path-upgrade").await?;
    let provisioner = NativeAccountProvisioner::new(&deployment);
    let (delegate, delegate_id) = provisioner
        .provision(
            &deployment.station,
            "upgrade-issuer",
            "ak:device:01904100-0000-7000-8000-00000000aad1",
        )
        .await?;
    let (reader, reader_id) = provisioner
        .provision(
            &deployment.station,
            "upgrade-reader",
            "ak:device:01904100-0000-7000-8000-00000000aad2",
        )
        .await?;
    let owner = &deployment.controller;
    let realm = owner.create_realm("Retained delegation route").await?;
    let strand = owner.default_strand_id(&realm)?;
    owner.add_member(&realm, &delegate).await?;
    owner.add_member(&realm, &reader).await?;
    // Isolate the grant upgrade from independent changes to account onboarding.
    // Both grants below must actually be accepted and stored by the older server.
    deployment
        .station
        .upgrade_external_process(
            previous,
            &[(
                "COLAND_SESSION_GRANT_INTROSPECTION_URL",
                format!(
                    "{}/_coauth/internal/session-grants/introspect",
                    deployment.coauth.base_url()
                ),
            )],
        )
        .await?;
    let issue = ["ak.capability.grant"];
    let write = ["ak.message.create"];
    let (permit, _) = owner
        .grant_realm_actions_to(&realm, &delegate.actor, &issue)
        .await?;
    delegate.remember_grant(&realm, &permit, &issue);
    let rule = serde_json::from_value(
        json!({"constraint_kind":"authority_control","effect":"allow",
        "max_authority_depth":1,"authority_path_ids":[deployment.account.principal_id, delegate_id.principal_id]}),
    )?;
    let (parent, _) = owner
        .grant_realm_actions_with_constraints_to(&realm, &delegate.actor, &write, vec![rule])
        .await?;
    let parent_id = arkret_wire::GrantId::new(parent)?;
    let event_id = arkret_wire::EventId::from_token_bytes(parent_id.token_bytes())?;
    let before = owner.sdk().committed_event_get(&event_id).await?;
    deployment
        .station
        .upgrade_external_process(replacement, &[])
        .await?;
    let retained = owner.sdk().committed_event_get(&event_id).await?;
    ensure!(
        before == retained,
        "signed parent changed across process upgrade"
    );
    let arkret_wire::CommittedEventView::Full(full) = retained else {
        anyhow::bail!("retained parent not disclosed")
    };
    let mut child = full.event.payload["grant"].clone();
    child["issuer_id"] = json!(arkret_wire::ActorId::account(delegate_id));
    child["subject"] = json!(arkret_wire::ActorId::account(reader_id));
    child["issued_at"] = json!(arkret_canonical::format_timestamp_canonical(
        chrono::Utc::now()
    ));
    child["issuer_authority_refs"] = json!([{"kind":"grant","grant_id":parent_id}]);
    child["constraints"] =
        json!([{"constraint_kind":"authority_control","effect":"allow","max_authority_depth":0}]);
    let event = delegate
        .author_event(&realm, "ak.capability.grant", json!({"grant":child}))
        .await?;
    delegate.submit_authored_event(&event).await?;
    reader.remember_grant(
        &realm,
        arkret_wire::GrantId::from_event_id(&event.event_id).as_str(),
        &write,
    );
    reader
        .send_message(
            &realm,
            &strand,
            "post-upgrade child of the retained signed grant",
        )
        .await?;
    Ok(())
}

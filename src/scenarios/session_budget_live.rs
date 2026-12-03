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
) -> Result<(chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)> {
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
        activity_at,
        operation: bound,
        ..
    } = check
    else {
        anyhow::bail!("issuer did not return current budget history")
    };
    ensure!(
        bound.as_ref() == operation,
        "issuer returned another operation"
    );
    Ok((started_at, activity_at))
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
        "inactivity_timeout": "PT30M",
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
    let (start, before) = observation(&http, &issuer_url, &operation)
        .await
        .context("read issuer anchors")?;
    // Block only the issuer receipt insert; a read-only budget check and the
    // independent Station commit can still finish. Both services will restart
    // before any receipt is allowed to commit.
    let issuer_database = issuer.pg.connect_url.clone();
    let event_id = event.event_id.to_string();
    let (ready, locked) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let fence = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&issuer_database, postgres::NoTls)?;
        let mut transaction = db.transaction()?;
        transaction.batch_execute("SET LOCAL lock_timeout='10s'; LOCK TABLE oauth_session_budget_confirmations IN SHARE MODE")?;
        ready
            .send(())
            .map_err(|_| anyhow::anyhow!("receipt test ended"))?;
        wait.recv_timeout(Duration::from_secs(120))?;
        let recorded: bool = transaction.query_one(
            "SELECT EXISTS (SELECT 1 FROM oauth_session_budget_confirmations WHERE event_id=$1)",
            &[&event_id],
        )?.get(0);
        ensure!(!recorded, "issuer confirmed the fenced message");
        transaction.commit()?;
        Ok(())
    });
    locked.await?;
    member.submit_authored_event(&event).await?;
    fixture.server.stop_external_process().await?;
    issuer.kill_immediately()?;
    release.send(())?;
    fence.await??;
    issuer.restart_same_config().await?;
    fixture.server.start_external_process().await?;
    issuer
        .wait_for_owning_station(Duration::from_secs(60))
        .await?;
    eprintln!("session-budget: message committed before issuer receipt; both services restarted");
    let first = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let (same, activity) = observation(&http, &issuer_url, &operation)
                .await
                .context("read issuer anchors")?;
            ensure!(same == start, "session restarted during publication");
            if activity > before {
                return anyhow::Ok(activity);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await??;
    member.submit_authored_event(&event).await?;
    issuer.kill_immediately()?;
    issuer.restart_same_config().await?;
    fixture.server.restart_external_process().await?;
    issuer
        .wait_for_owning_station(Duration::from_secs(60))
        .await?;
    ensure!(
        observation(&http, &issuer_url, &operation).await? == (start, first),
        "restart or replay reset anchors"
    );
    let fresh = fixture
        .refresh_for_device(&member)
        .await
        .context("refresh the presenting device session")?;
    operation.grant.id = fresh.session_grant_id.clone();
    ensure!(
        observation(&http, &issuer_url, &operation).await? == (start, first),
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
    Ok(())
}

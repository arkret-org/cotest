//! Local Realm submission across independently restarted Station and issuer processes.
#[cfg(test)]
use std::time::Duration;

use anyhow::{Context, Result, ensure};
#[cfg(test)]
use serde_json::json;

#[cfg(test)]
use super::_helpers::canonical_api::CanonicalApiFixture;
#[cfg(test)]
use super::_helpers::native_account::NativeAccountProvisioner;
#[cfg(test)]
use crate::harness::ClientSession;
#[cfg(test)]
use crate::harness::deployment::actual_agent_deployment;

/// Test-only read of the issuer fixture. Production authorization always goes
/// through the Station with the exact presented credential.
pub(super) async fn observation(
    url: &str,
    grant: &arkret_wire::SessionGrantRef,
    account: &arkret_wire::AccountId,
    revoked: bool,
) -> Result<arkret_canonical::Timestamp> {
    let url = url.to_owned();
    let grant = grant.clone();
    let account = account.clone();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let id = grant.id.as_str().rsplit(':').next().context("grant UUID")?;
        let row = db.query_one(
            "SELECT canonical_metadata, lifecycle_state FROM oauth_session_grants WHERE issuer_id=$1 AND grant_id::text=$2",
            &[&grant.issuer_id.as_str(), &id],
        )?;
        let bytes: Vec<u8> = row.get(0);
        let metadata: arkret_models_identity::SessionGrantMetadata = serde_json::from_slice(&bytes)?;
        metadata.validate()?;
        ensure!(metadata.grant_ref() == grant && metadata.account_id == account && metadata.audience_id == account.station_id);
        ensure!(arkret_canonical::canonical_json_bytes(&metadata)? == bytes);
        ensure!(row.get::<_, String>(1) == if revoked { "revoked" } else { "active" });
        Ok(metadata.session_anchor_at)
    }).await?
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
    let mut grant_ref = original;
    let db = issuer.pg.connect_url.clone();
    let start = observation(&db, &grant_ref, &account, false).await?;
    member.submit_authored_event(&event).await?;
    ensure!(observation(&db, &grant_ref, &account, false).await? == start);
    member.submit_authored_event(&event).await?;
    issuer.kill_immediately()?;
    issuer.restart_same_config().await?;
    fixture.server.restart_external_process().await?;
    issuer
        .wait_for_owning_station(Duration::from_secs(60))
        .await?;
    ensure!(
        observation(&db, &grant_ref, &account, false).await? == start,
        "restart or replay reset anchors"
    );
    let fresh = fixture
        .refresh_for_device(&member)
        .await
        .context("refresh the presenting device session")?;
    grant_ref = fresh.grant_ref();
    ensure!(
        observation(&db, &grant_ref, &account, false).await? == start,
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
    if let Ok(wait) = std::time::Duration::try_from(
        accepted_at + jiff::SignedDuration::from_secs(30) - arkret_canonical::Timestamp::now(),
    ) {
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
        observation(&db, &grant_ref, &account, false).await? == start,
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
    ensure!(observation(&db, &grant_ref, &account, true).await? == start);
    let result = send(&attempted)?.send().await?;
    ensure!(
        matches!(result.status().as_u16(), 401 | 403),
        "revoked credential still authenticated: {}",
        result.status()
    );
    Ok(())
}

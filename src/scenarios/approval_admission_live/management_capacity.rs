//! Concurrent governance writes through the actual holder session and Station.
use anyhow::{Context, Result, ensure};
use arkret_models_kernel::governance::operation_wire::PolicySetStatePayload;
use arkret_wire::{
    ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, Event, EventAdmissionSubmission,
    EventKind, Problem, RealmStateSnapshot, ReasonCode, StreamCommit,
};
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::{submit, submit_and_expect_commit};
use crate::harness::deployment::{ActualAgentDeployment, actual_agent_deployment};
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows;
use crate::scenarios::human_device_producer_live::create_realm_with_join_rule;

async fn create(site: &ActualAgentDeployment, realm: &str, family: &str) -> Result<Event> {
    let actor = ActorId::account(site.account.clone());
    let id = format!("ak:policy:{}", uuid::Uuid::now_v7());
    let operation = match family {
        "agent" => "join",
        "applet" => "create_bot",
        _ => unreachable!(),
    };
    let payload: PolicySetStatePayload = serde_json::from_value(json!({
        "policy_id":id, "expected_commit_id":null,
        "value":{
            "schema":"ak.schema.policy.v1","id":id,"realm_id":realm,
            "policy_kind":family,"default_effect":"allow","created_by":actor,
            "created_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now()),
            "rules":[{
                "rule_key":"creation_review","kind":family,"effect":"require_review",
                (format!("{family}_target")):{"kind":"all"},
                (format!("{family}_operations")):[operation],
                "review_requirement":{"approver_actor_ids":[actor],"min_approver_count":1,"max_age_ms":3600000}
            }]
        }
    }))?;
    payload.validate()?;
    site.controller
        .author_event(
            realm,
            EventKind::PolicySet.as_str(),
            serde_json::to_value(payload)?,
        )
        .await
}

async fn accept(site: &ActualAgentDeployment, event: &Event) -> Result<StreamCommit> {
    submit_and_expect_commit(
        &site.controller,
        &site.account,
        &site.controller.device_id,
        event,
    )
    .await
}

fn refused((status, body): (StatusCode, Value)) -> Result<()> {
    let problem: Problem = serde_json::from_value(body)?;
    problem.validate()?;
    ensure!(
        status == StatusCode::CONFLICT
            && problem.status == 409
            && problem.code() == "failed_precondition"
            && problem.diagnostic_code() == ReasonCode::STATE_ENTRY_LIMIT_EXCEEDED,
        "unexpected capacity response: {status} {}",
        problem.diagnostic_code()
    );
    Ok(())
}

async fn compete(site: &ActualAgentDeployment, realm: &str, family: &str) -> Result<()> {
    let db = site
        .station
        .owned_database_url()
        .context("missing owned Station database")?;
    let limit = RealmStateSnapshot::MANAGEMENT_POLICY_SLOTS;
    ensure!(limit == 6);
    for _ in 1..limit {
        let policy = create(site, realm, family).await?;
        accept(site, &policy).await?;
    }
    let a = EventAdmissionSubmission::new(create(site, realm, family).await?);
    let b = EventAdmissionSubmission::new(create(site, realm, family).await?);
    ensure!(a.event.payload["policy_id"] != b.event.payload["policy_id"]);
    let client = &site.controller;
    let (left, right) = tokio::try_join!(submit(client, &a), submit(client, &b))?;
    let (winner, loser, body) = match (left, right) {
        ((StatusCode::OK, body), other) => {
            refused(other)?;
            (&a, &b, body)
        }
        (other, (StatusCode::OK, body)) => {
            refused(other)?;
            (&b, &a, body)
        }
        ((x, _), (y, _)) => anyhow::bail!("expected one accepted {family} policy, got {x} and {y}"),
    };
    let AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit,
    } = serde_json::from_value(body)?
    else {
        anyhow::bail!("winner not committed")
    };
    ensure!(commit.event_ref == winner.event.event_id);
    ensure!(
        client
            .sdk()
            .committed_event_get(&commit.event_ref)
            .await?
            .reducer_input()
            == Some(&winner.event)
    );

    // Removing review from a live policy is a replacement, not a free slot.
    let mut change = serde_json::to_value(&winner.event.payload)?;
    change["expected_commit_id"] = json!(commit.commit_id);
    let rule = change["value"]["rules"][0]
        .as_object_mut()
        .context("review rule")?;
    rule.remove("review_requirement");
    rule.insert("effect".into(), json!("allow"));
    let update = client
        .author_event(realm, EventKind::PolicySet.as_str(), change)
        .await?;
    let updated = accept(site, &update).await?;
    let before = acceptance_rows(db).await?;
    let policies: Vec<_> = before["policy_current_states"]
        .as_array()
        .context("policy rows")?
        .iter()
        .filter(|r| r["realm_id"] == realm && r["value"]["policy_kind"] == family)
        .collect();
    ensure!(
        policies.len() == limit
            && policies
                .iter()
                .any(|r| r["policy_id"] == update.payload["policy_id"]
                    && r["current_commit_id"] == json!(updated.commit_id)
                    && r["value"] == update.payload["value"])
    );
    ensure!(
        !before.to_string().contains(loser.event.event_id.as_str())
            && !before.to_string().contains(
                loser.event.payload["policy_id"]
                    .as_str()
                    .context("policy id")?
            )
    );
    refused(submit(client, loser).await?)?;
    ensure!(
        acceptance_rows(db).await? == before,
        "rejected policy changed accepted state"
    );
    println!(
        "[management-capacity] family={family} concurrent_winners=1 slots={limit} replaced=1 overflow_zero_writes=1"
    );
    Ok(())
}

pub async fn run() -> Result<()> {
    let site = actual_agent_deployment("policy-capacity").await?;
    let realm = create_realm_with_join_rule(
        &site.controller,
        "Policy capacity",
        "closed",
        &[&site.station],
    )
    .await?;
    compete(&site, &realm, "agent").await?;
    compete(&site, &realm, "applet").await
}

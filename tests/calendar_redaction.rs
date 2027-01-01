//! Exercise signed Realm writes and read the paired Calendar projection
//! from the owned Station. No direct database mutations or mock credentials.
use anyhow::{Context, Result, ensure};
use arkret_wire::{
    ActorId, Event, EventAdmissionSubmission, EventKind, Problem, ReasonCode, SchemaId, StrandId,
    StreamCommit,
};
use cotest::harness::deployment::{ActualAgentDeployment, actual_agent_deployment};
use cotest::harness::{
    CanonicalJsonBody, event_signing_identity_for_device,
    refresh_typed_event_proof_with_signing_seed,
};
use cotest::scenarios::human_device_producer_live::{
    create_realm_with_join_rule, submit_and_expect_commit,
};
use reqwest::StatusCode;
use serde_json::{Value, json};

const CALENDAR: &str = SchemaId::CALENDAR_EVENT_V1;
const CUSTOM: &str = "ak.schema.calendar_retention_fixture.v1";

// One statement observes a single MVCC cut. Bind the Strand, its schedule,
// and the assertion set to their accepting revisions. Include the Realm's
// immutable journal and definitions so refusals must leave them unchanged.
async fn cut(site: &ActualAgentDeployment, realm: &str) -> Result<Value> {
    let url = site
        .station
        .owned_database_url()
        .context("owned Station database required")?
        .to_owned();
    let realm = realm.to_owned();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let row = db.query_one(
            "SELECT jsonb_build_object(
              'commits', (SELECT jsonb_agg(commit_id ORDER BY commit_id) FROM stream_commits WHERE realm_id=$1),
              'events', (SELECT jsonb_agg(envelope->>'event_id' ORDER BY pk) FROM canonical_events WHERE realm_id=$1),
              'schemas', (SELECT jsonb_object_agg(schema,value) FROM schema_definition_current_states WHERE realm_id=$1),
              'strands', (SELECT jsonb_object_agg(strand_id,jsonb_build_object(
                   'value',value,'schedule',calendar_schedule_source_value,
                   'revision',jsonb_build_object('commit_id',current_commit_id,'stream_position',current_stream_position)))
                 FROM strand_current_states WHERE realm_id=$1),
              'redactions', (SELECT jsonb_object_agg(target_ref,jsonb_build_object(
                   'value',value,'revision',jsonb_build_object('commit_id',current_commit_id,'stream_position',current_stream_position)))
                 FROM object_redaction_current_states WHERE realm_id=$1)
            )", &[&realm],
        )?;
        Ok(row.try_get(0)?)
    }).await?
}

async fn refuse(
    site: &ActualAgentDeployment,
    realm: &str,
    event: Event,
    status: StatusCode,
    code: &str,
    reason: Option<&str>,
) -> Result<()> {
    let before = cut(site, realm).await?;
    let response = site
        .controller
        .post("/_arkret/self/events")
        .canonical_json(&EventAdmissionSubmission::new(event))?
        .send()
        .await?;
    ensure!(
        response.status() == status,
        "expected {status}, got {}",
        response.status()
    );
    let problem: Problem = response.json().await?;
    problem.validate()?;
    ensure!(
        problem.status == status.as_u16()
            && problem.code() == code
            && reason.is_none_or(|expected| problem.diagnostic_code() == expected),
        "unexpected refusal {} / {}",
        problem.code(),
        problem.diagnostic_code()
    );
    ensure!(
        cut(site, realm).await? == before,
        "refused write changed the Realm journal or current state"
    );
    Ok(())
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

async fn define(site: &ActualAgentDeployment, realm: &str, id: &str) -> Result<Event> {
    site.controller
        .author_event(
            realm,
            EventKind::SchemaDefine.as_str(),
            json!({
                "value":{
                    "$schema":"https://json-schema.org/draft/2020-12/schema","$id":id,
                    "x_arkret_extension_container":"strand_metadata_fields",
                    "properties":{
                        "calendar":{"preservable_on_redaction":true},
                        "label":{"preservable_on_redaction":true}
                    }
                }
            }),
        )
        .await
}

async fn create(site: &ActualAgentDeployment, realm: &str, refs: Value) -> Result<Event> {
    let client = &site.controller;
    let actor = ActorId::account(site.account.clone());
    let mut event=client.author_event(realm,EventKind::StrandCreate.as_str(),json!({
        "object":{
            "schema":"ak.schema.strand.v1","realm_id":realm,"schema_refs":refs,
            "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
            "metadata":{"title":"Private schedule","fields":{"label":"public","calendar":{
                "start":"2027-06-21T09:00:00","end":"2027-06-21T10:00:00",
                "timezone":"America/Los_Angeles","tzdb_version":"2025b",
                "all_day":false,"status":"confirmed",
                "recurrence":{"frequency":"weekly","count":10},
                "attendees":[{"actor_id":actor,"role":"organizer"}]
            }}},
            "state":"active","created_by":actor,
            "created_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())
        }
    })).await?;
    let at = serde_json::to_value(&event)?["created_at"].clone();
    event.payload.get_mut("object").context("missing Strand")?["created_at"] = at;
    let (seed, _) = event_signing_identity_for_device(&client.actor, &client.device_id);
    refresh_typed_event_proof_with_signing_seed(&mut event, seed)?;
    Ok(event)
}

async fn paired(
    site: &ActualAgentDeployment,
    realm: &str,
    id: &str,
    commit: &StreamCommit,
    active: bool,
) -> Result<Value> {
    let snapshot = cut(site, realm).await?;
    let row = &snapshot["strands"][id];
    let revision = json!({"commit_id":commit.commit_id,"stream_position":commit.stream_position});
    let source = active.then(|| {
        json!({"event_id":commit.event_ref,"commit_id":commit.commit_id,
        "stream_ref":commit.stream_ref,"stream_position":commit.stream_position})
    });
    let schedule = json!({"effective_scope":{"kind":"realm","realm_id":realm},
        "strand_revision":revision,"source":source,"metadata_context":null});
    ensure!(
        row["revision"] == revision && row["schedule"] == schedule,
        "durable schedule or Strand is not at the accepted revision"
    );
    ensure!(
        snapshot["schemas"].get(CALENDAR).is_none(),
        "the Station shadowed the calendar profile"
    );
    if active {
        ensure!(snapshot["redactions"].get(id).is_none());
    } else {
        ensure!(snapshot["redactions"][id]["revision"] == revision);
    }
    use arkret_models_applet::exact_current_state::{
        CalendarScheduleSourceExactSelector, CalendarScheduleSourceExactSelectorKind,
        ExactCurrentStateReadRequestBody, ExactCurrentStateSelector,
    };
    let selector =
        ExactCurrentStateSelector::CalendarScheduleSource(CalendarScheduleSourceExactSelector {
            kind: CalendarScheduleSourceExactSelectorKind::CalendarScheduleSource,
            strand_id: StrandId::new(id.to_owned())?,
        });
    let response = site
        .controller
        .post("/_arkret/self/current-state/exact")
        .canonical_json(&ExactCurrentStateReadRequestBody {
            stream_ref: commit.stream_ref.clone(),
            selector,
        })?
        .send()
        .await?;
    ensure!(
        response.status() == StatusCode::OK,
        "Calendar read failed: {}",
        response.status()
    );
    let body: Value = response.json().await?;
    ensure!(
        body["current_state"]
            == json!({
                "selector": {"kind":"calendar_schedule_source","strand_id":id},
                "revision": revision,
                "value": schedule,
            }),
        "Calendar exact read differs from its durable pair"
    );
    Ok(row["value"].clone())
}

#[tokio::test(flavor = "multi_thread")]
async fn reserved_calendar_cannot_be_shadowed_or_retained_after_redaction() -> Result<()> {
    let site = actual_agent_deployment("calendar-redaction").await?;
    let client = &site.controller;
    let realm =
        create_realm_with_join_rule(client, "Calendar erasure", "closed", &[&site.station]).await?;
    let realm = realm.as_str();
    let shadow = define(&site, realm, CALENDAR).await?;
    refuse(
        &site,
        realm,
        shadow,
        StatusCode::UNPROCESSABLE_ENTITY,
        "schema_violation",
        None,
    )
    .await?;
    let invalid = create(&site, realm, json!([CALENDAR, "ak.schema.space.v1"])).await?;
    refuse(
        &site,
        realm,
        invalid,
        StatusCode::UNPROCESSABLE_ENTITY,
        "schema_violation",
        None,
    )
    .await?;
    let custom = define(&site, realm, CUSTOM).await?;
    accept(&site, &custom).await?;
    let definitions = cut(&site, realm).await?;
    ensure!(
        definitions["schemas"][CUSTOM] == custom.payload["value"]
            && definitions["schemas"].get(CALENDAR).is_none()
    );

    for refs in [json!([CALENDAR, CUSTOM]), json!([CUSTOM, CALENDAR])] {
        let event = create(&site, realm, refs.clone()).await?;
        let created = accept(&site, &event).await?;
        let strand = StrandId::from_event_id(&event.event_id);
        let id = strand.as_str();
        let original = paired(&site, realm, id, &created, true).await?;
        ensure!(
            original["state"] == "active"
                && original["schema_refs"] == refs
                && original["metadata"] == event.payload["object"]["metadata"]
                && original.pointer("/metadata/fields/calendar").is_some(),
            "accepted Strand did not store its signed schedule"
        );
        let locked = client
            .author_event(
                realm,
                EventKind::Redaction.as_str(),
                json!({"target_ref":id,"preserve":["metadata.fields.calendar"]}),
            )
            .await?;
        refuse(
            &site,
            realm,
            locked,
            StatusCode::CONFLICT,
            "failed_precondition",
            Some(ReasonCode::REDACTION_PRESERVE_NOT_STRICT_SUBSET),
        )
        .await?;

        // Only this custom field survives. The second assertion removes it
        // without moving the original terminal time or reviving the schedule.
        let erase = client
            .author_event(
                realm,
                EventKind::Redaction.as_str(),
                json!({"target_ref":id,"preserve":["metadata.fields.label"]}),
            )
            .await?;
        let erased = accept(&site, &erase).await?;
        let mut expected = json!({
            "schema":"ak.schema.strand.v1","id":id,"realm_id":realm,"schema_refs":refs,
            "state":"redacted","state_changed_at":arkret_canonical::format_timestamp_canonical(erased.committed_at),
            "tracks":{"discussion":{"primary":true}},"metadata":{"fields":{"label":"public"}}
        });
        ensure!(
            paired(&site, realm, id, &erased, false).await? == expected,
            "redaction left unrequested content or changed retained fields"
        );
        let narrow = client
            .author_event(
                realm,
                EventKind::Redaction.as_str(),
                json!({"target_ref":id,"preserve":[]}),
            )
            .await?;
        let tightened = accept(&site, &narrow).await?;
        expected
            .as_object_mut()
            .context("invalid expected Strand")?
            .remove("metadata");
        ensure!(
            paired(&site, realm, id, &tightened, false).await? == expected,
            "tightening changed the terminal Strand skeleton or restored erased fields"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn calendar_does_not_mask_an_uncommitted_custom_definition() -> Result<()> {
    let site = actual_agent_deployment("calendar-missing").await?;
    let realm = create_realm_with_join_rule(
        &site.controller,
        "Missing binding",
        "closed",
        &[&site.station],
    )
    .await?;
    let missing = create(&site, &realm, json!([CALENDAR, CUSTOM])).await?;
    refuse(
        &site,
        &realm,
        missing,
        StatusCode::CONFLICT,
        "stream_resync_required",
        Some(ReasonCode::DEPENDENCY_MISSING),
    )
    .await
}

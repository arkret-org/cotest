use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
use arkret_models_kernel::authority_commit::{
    AuthorityForwardBranch, PeerAuthorityForwardMlsRequestBody,
};
use reqwest::StatusCode;

use super::*;

pub(super) struct Sites<'a> {
    pub home: &'a ArkretServer,
    pub governor: &'a ArkretServer,
    pub home_db: &'a str,
    pub governor_db: &'a str,
}

pub(super) async fn accepted(db: &str, event: &Event) -> Result<(i64, i64, i64)> {
    let id = event.event_id.to_string();
    query(db, move |db| {
        let row = db.query_one(
            "SELECT (SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=$1 AND state='committed'),
             (SELECT count(*) FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE e.envelope->>'event_id'=$1),
             (SELECT count(*) FROM content_recovery_group_commits WHERE event_ref=$1)",
            &[&id],
        )?;
        Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?))
    }).await
}

async fn totals(db: &str, scope: &ScopeRef) -> Result<(i64, i64, i64)> {
    let scope = arkret_canonical::canonical_json_string(scope)?;
    query(db, move |db| {
        let row = db.query_one(
            "SELECT count(*) FILTER (WHERE e.state='committed'), count(c.commit_id),
         (SELECT count(*) FROM content_recovery_group_commits WHERE scope_key=$1)
         FROM canonical_events e LEFT JOIN stream_commits c ON c.event_pk=e.pk
         WHERE e.scope_ref=($1::text)::jsonb AND e.kind='ak.mls.commit'",
            &[&scope],
        )?;
        Ok((row.get(0), row.get(1), row.get(2)))
    })
    .await
}

async fn self_post(member: &Member, bytes: &[u8]) -> Result<(StatusCode, Vec<u8>)> {
    // Keep forbidden recovery_source bytes intact for the actual HTTP boundary.
    let mut body: Value = serde_json::from_slice(bytes)?;
    let key: arkret_wire::UuidV7 = serde_json::from_value(
        body.as_object_mut()
            .context("frozen MLS request object")?
            .remove("idempotency_key")
            .context("frozen idempotency key")?,
    )?;
    let reply = member
        .client
        .post("/_arkret/self/events")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", key.as_uuid().to_string())
        .body(arkret_canonical::canonical_json_bytes(&body)?)
        .send()
        .await?;
    Ok((reply.status(), reply.bytes().await?.to_vec()))
}

#[derive(Clone, Copy)]
enum Refusal {
    OldDevice,
    Inventory,
    Base,
    ClientSource,
    PeerSource(&'static str),
}

struct Cut<'a> {
    sites: &'a Sites<'a>,
    db: &'a str,
    state: &'a MlsGroupValue,
    counts: [(i64, i64, i64); 2],
}

impl Cut<'_> {
    async fn denied(
        &self,
        label: &str,
        event: &Event,
        reply: (StatusCode, Vec<u8>),
        cause: Refusal,
    ) -> Result<()> {
        let (status, bytes) = reply;
        let body: Value = serde_json::from_slice(&bytes)?;
        let problem = serde_json::from_value::<arkret_wire::Problem>(body.clone())
            .with_context(|| format!("{label} expected a refusal, received {status} {body}"))?;
        ensure!(problem.status == status.as_u16());
        let code = problem.code();
        let detail = body["detail"].as_str().unwrap_or_default();
        let matches = match cause {
            Refusal::OldDevice => matches!(
                (status.as_u16(), code),
                (403, "device_unauthorized") | (409, "device_revoked")
            ),
            Refusal::Inventory => {
                status == StatusCode::CONFLICT
                    && code == "failed_precondition"
                    && (detail.contains("exact prepared inventory")
                        || detail == "local recovery private inventory original differs")
            }
            Refusal::Base => {
                status == StatusCode::CONFLICT
                    && code == "failed_precondition"
                    && (body["reason_code"] == "governance_binding_mismatch"
                        || detail.contains("differs from recovery base"))
            }
            Refusal::ClientSource => {
                status == StatusCode::UNPROCESSABLE_ENTITY && code == "schema_violation"
            }
            Refusal::PeerSource(expected) => {
                status == StatusCode::UNPROCESSABLE_ENTITY
                    && code == "schema_violation"
                    && (detail.contains(expected)
                        || detail == "invalid ak.peer.events.command.submit.v1 closed request body")
            }
        };
        ensure!(matches, "{label} unexpected {status} {body}");
        for (index, store) in [self.sites.home_db, self.sites.governor_db]
            .into_iter()
            .enumerate()
        {
            ensure!(
                accepted(store, event).await? == (0, 0, 0),
                "{label} accepted an invalid event"
            );
            ensure!(
                totals(store, &event.scope_ref).await? == self.counts[index],
                "{label} changed other acceptance records"
            );
        }
        check_current(self.db, self.state).await?;
        eprintln!(
            "{label} event={} HTTP={} code={code} reason={} detail={} epoch={} H/G event,commit,recovery=(0,0,0)",
            event.event_id,
            status.as_u16(),
            body["reason_code"],
            body["detail"],
            self.state.epoch
        );
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    sites: &Sites<'_>,
    label: &str,
    old: &Member,
    current: &Member,
    frozen: &Frozen,
    wrong_inventory: &(MlsCommitSubmission, MlsGroupStateMaterial),
    wrong_base: &(MlsCommitSubmission, MlsGroupStateMaterial),
    valid: &(MlsCommitSubmission, MlsGroupStateMaterial),
) -> Result<()> {
    let pending = &frozen.pending;
    let db = if label == "local" {
        sites.home_db
    } else {
        sites.governor_db
    };
    let cut = Cut {
        sites,
        db,
        state: &pending.middle,
        counts: [
            totals(sites.home_db, &pending.proposal.scope_ref).await?,
            totals(sites.governor_db, &pending.proposal.scope_ref).await?,
        ],
    };
    check_current(db, &pending.middle).await?;
    let (_, commits, recovery) = cut.counts[usize::from(label != "local")];
    ensure!(
        commits >= 2 && recovery == 1,
        "missing accepted Add or first External"
    );
    cut.denied(
        &format!("{label}/old"),
        &pending.proposal,
        self_post(old, &frozen.request).await?,
        Refusal::OldDevice,
    )
    .await?;
    for (name, unit, cause) in [
        ("wrong-inventory", wrong_inventory, Refusal::Inventory),
        ("wrong-base", wrong_base, Refusal::Base),
    ] {
        let bytes = arkret_canonical::canonical_json_bytes(&unit.0)?;
        cut.denied(
            &format!("{label}/{name}"),
            &unit.0.commit_event,
            self_post(current, &bytes).await?,
            cause,
        )
        .await?;
    }
    // A real attestation is still forbidden on self, even on a locally governed Realm.
    let with_source = valid
        .0
        .clone()
        .for_origin_forward(Some(frozen.source.clone()));
    cut.denied(
        &format!("{label}/client-supplied-source"),
        &valid.0.commit_event,
        self_post(
            current,
            &arkret_canonical::canonical_json_bytes(&with_source)?,
        )
        .await?,
        Refusal::ClientSource,
    )
    .await?;
    if label == "local" {
        return Ok(());
    }

    // Keep the origin's original service attestation intact. A receiver must reject
    // unrelated signed originals, without consulting the sender's private inventory.
    let id = pending.joined.event.event_id.to_string();
    let stored: Value = query(sites.home_db, move |db| {
        Ok(db
            .query_one(
                "SELECT f.recovery_source_json FROM authority_forward_attempts f
             JOIN canonical_events e ON e.pk=f.event_pk
             JOIN stream_commits c ON c.event_pk=e.pk
             WHERE e.envelope->>'event_id'=$1 AND f.terminal_outcome_json->'commit'=c.commit_json",
                &[&id],
            )?
            .try_get(0)?)
    })
    .await?;
    ensure!(stored == json!(frozen.source));
    let old_request: MlsCommitSubmission = serde_json::from_slice(&frozen.request)?;
    for (name, request, material, source) in [
        ("old", &old_request, &pending.public, Some(&frozen.source)),
        (
            "wrong-inventory",
            &wrong_inventory.0,
            &wrong_inventory.1,
            Some(&frozen.source),
        ),
        (
            "wrong-base",
            &wrong_base.0,
            &wrong_base.1,
            Some(&frozen.source),
        ),
        ("unrelated-source", &valid.0, &valid.1, Some(&frozen.source)),
        ("missing-source", &valid.0, &valid.1, None),
    ] {
        let envelope = PeerAuthorityForwardMlsRequestBody {
            session_anchor_at: None,
            endpoint_auth_bundles: vec![],
            service_resolutions: vec![],
            branch: AuthorityForwardBranch::AuthorityForward,
            mls_submission: request.clone().for_origin_forward(source.cloned()),
            mls_group_state_material: material.clone(),
            mls_add_claim_sources: None,
            content_backup_sources: None,
            producer_device_evidence: None,
            producer_agent_evidence: None,
        };
        let validation = envelope
            .validate_replay_shape()
            .err()
            .context("peer envelope unexpectedly matched the original recovery source")?;
        let expected = if source.is_some() {
            "recovery source differs from exact original submission binding"
        } else {
            "peer recovery submission requires exactly its owning-Station source"
        };
        ensure!(
            validation.to_string().contains(expected),
            "unexpected peer refusal: {validation}"
        );
        let wire = arkret_canonical::canonical_json_bytes(
            &PeerAuthoritySubmitRequestBody::AuthorityForwardMls(envelope),
        )?;
        let reply = sites
            .governor
            .signed_peer_post(
                sites.home,
                "/_arkret/peer/events",
                &wire,
                sites.governor.service_id(),
            )
            .await?;
        eprintln!("peer/{name} immutable recovery evidence: {validation}");
        cut.denied(
            &format!("peer/{name}"),
            &request.commit_event,
            reply,
            Refusal::PeerSource(expected),
        )
        .await?;
    }
    Ok(())
}

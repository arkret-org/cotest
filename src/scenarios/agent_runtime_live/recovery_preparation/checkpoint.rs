//! A replacement signs its own progress with its issued runtime and frozen PCR cut.
use arkret_event_draft::PcrContentCoverage;
use arkret_models_crypto::{ContentRecoveryCheckpoint, ContentRecoveryState};
use arkret_wire::{BlobRef, CommittedEventView, StreamScanDirection, StreamScanRequestBody};

use super::*;
use crate::harness::CanonicalJsonBody;

pub(super) struct VerifiedCoverage {
    pub head: arkret_wire::Hash,
    pub originals: u64,
    pub protected_originals: Vec<arkret_wire::EventId>,
}

pub(super) async fn verify_coverage(
    custodian: &TestActorClient,
    inventory: &ContentRecoveryInventory,
) -> Result<VerifiedCoverage> {
    use arkret_event_draft::EventContentEnvelopesExt as _;
    let mut protected_originals = Vec::new();
    let mut coverage = None;
    let mut after = None;
    let cut = &inventory.pcr_cut;
    while after != Some(cut.stream_position) {
        let request = StreamScanRequestBody {
            realm_id: cut.stream_ref.realm_id().clone(),
            stream_ref: cut.stream_ref.clone(),
            direction: StreamScanDirection::After(after),
            limit: 64,
        };
        let page = custodian.sdk().scan_commit_stream(&request).await?;
        page.validate_for_request(&request)?;
        ensure!(
            !page.committed_events.is_empty(),
            "runtime PCR scan ended before the prepared cut"
        );
        for row in page.committed_events {
            let CommittedEventView::Full(original) = row else {
                anyhow::bail!("custodian could not read the original Agent PCR coverage");
            };
            if coverage.is_none() {
                ensure!(original.commit.stream_position == 0);
                coverage = Some(PcrContentCoverage::new(
                    original.event.event_id.clone(),
                    cut.clone(),
                )?);
            }
            coverage
                .as_mut()
                .context("missing PCR genesis")?
                .append(&original)?;
            if !original.event.event_content_envelopes()?.is_empty() {
                protected_originals.push(original.event.event_id.clone());
            }
            after = Some(original.commit.stream_position);
            if after == Some(cut.stream_position) {
                ensure!(original.commit.commit_id == cut.commit_id);
                break;
            }
        }
    }
    let pages = coverage.context("empty PCR coverage")?.finish()?;
    let originals = pages.iter().map(|page| page.entries.len()).sum::<usize>();
    Ok(VerifiedCoverage {
        head: pages
            .last()
            .context("empty PCR coverage pages")?
            .page_digest
            .clone(),
        originals: u64::try_from(originals)?,
        protected_originals,
    })
}

pub(super) async fn pending(
    agent: &AgentRuntimeSession,
    inventory: &ContentRecoveryInventory,
    reference: &BlobRef,
    head: arkret_wire::Hash,
) -> Result<ContentRecoveryCheckpoint> {
    let checkpoint = ContentRecoveryCheckpoint {
        state: ContentRecoveryState::Pending,
        pcr_cut: inventory.pcr_cut.clone(),
        coverage_head_digest: head,
        restored_event_count: 0,
        cleanup_inventory_digest: None,
        cleanup_completed: false,
        inventory_blob_ref: reference.clone(),
        cleanup_blob_ref: None,
        replacement: inventory.replacement.clone(),
    };
    let signed = runtime_event(agent, &checkpoint)?;
    ensure!(signed.executed_by.is_none() && signed.actor_id == inventory.actor_id);
    let request = arkret_wire::AuthoritySubmitRequestBody::Event(
        crate::publication::initial_submission(signed.clone(), "")?,
    );
    let mut first = None;
    for _ in 0..2 {
        let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
            expect_json(
                agent
                    .runtime
                    .post("/_arkret/self/events")
                    .canonical_json(&request)?,
                StatusCode::OK,
            )
            .await?,
        )?;
        outcome.validate_for_request(&request)?;
        let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
            anyhow::bail!("native Agent checkpoint was not accepted");
        };
        ensure!(commit.event_ref == signed.event_id);
        if let Some(previous) = &first {
            ensure!(
                previous == &commit,
                "runtime retry produced a second pending Commit"
            );
        }
        first = Some(commit);
    }
    eprintln!(
        "Agent signed pending for its own prepared coverage; exact retry returned the original Commit"
    );
    Ok(checkpoint)
}

pub(super) fn runtime_event(
    agent: &AgentRuntimeSession,
    checkpoint: &ContentRecoveryCheckpoint,
) -> Result<Event> {
    let event = arkret_wire::test_support::raw_event_at(
        arkret_wire::event_kind_str::MLS_HISTORY_RECOVERY,
        ScopeRef::realm(agent.agent_pcr.clone()),
        agent.agent_account.principal_id.clone(),
        agent.agent_account.station_id.clone(),
        serde_json::to_value(checkpoint)?,
        arkret_canonical::normalize_timestamp_canonical(Utc::now()),
    )?;
    let signer = arkret_test_kit::seeded_signer_for_seed(
        agent.runtime_key.to_bytes(),
        agent.agent_did.clone(),
        agent.verification_method.clone(),
    );
    Ok(arkret_test_kit::sign_verifiable_event(
        event,
        &signer,
        agent.agent_pcr.digest_suite_code().digest_suite(),
    )?
    .expect_verifiable())
}

pub(super) async fn rejected_progress(
    controller: &TestActorClient,
    agent: &AgentRuntimeSession,
    mut checkpoint: ContentRecoveryCheckpoint,
    database: &str,
) -> Result<()> {
    let before = cleanup_state(database, &agent.key_authorization).await?;
    let device = controller.principal.as_ref().context("custodian device")?;
    let delegated = sign(
        arkret_event_draft::TypedEventDraft::<arkret_wire::event_spec::MlsHistoryRecovery>::new(
            ScopeRef::realm(agent.agent_pcr.clone()),
            ActorId::account(agent.agent_account.clone()),
            checkpoint.clone(),
        )?
        .with_executed_by(ActorId::account(agent.controller_account.clone()))
        .with_authorization_ref(
            arkret_wire::AuthorizationRef::new(agent.delegation.as_str())
                .map_err(anyhow::Error::msg)?,
        )
        .into_intent(arkret_canonical::normalize_timestamp_canonical(Utc::now()))?
        .author_with_digest_suite(agent.agent_pcr.digest_suite_code().digest_suite())?,
        &DidUrl::new(format!("{}#{}", device.did, device.device_id)).map_err(anyhow::Error::msg)?,
        device.device_signing_key.to_bytes(),
    )?;
    let refused_id = delegated.event_id.to_string();
    super::super::pcr_evidence::refuse_event(
        controller,
        database,
        delegated,
        "kind_outside_controller_delegation",
    )
    .await?;

    // A real inventory Blob is not evidence of completed group cleanup.
    checkpoint.state = ContentRecoveryState::Ready;
    checkpoint.restored_event_count = checkpoint.pcr_cut.stream_position + 1;
    checkpoint.cleanup_completed = true;
    checkpoint.cleanup_inventory_digest = Some(arkret_wire::Hash::new(
        checkpoint
            .inventory_blob_ref
            .as_str()
            .strip_prefix("ak:blob:")
            .context("addressed inventory")?,
    )?);
    checkpoint.cleanup_blob_ref = Some(checkpoint.inventory_blob_ref.clone());
    checkpoint.validate()?;
    let early = runtime_event(agent, &checkpoint)?;
    let request = crate::publication::initial_submission(early.clone(), "")?;
    let response = agent
        .runtime
        .post("/_arkret/self/events")
        .canonical_json(&request)?
        .send()
        .await?;
    ensure!(
        response.status() == StatusCode::CONFLICT,
        "false ready received {}",
        response.status()
    );
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        problem.code() == arkret_wire::ErrorCode::CONFLICT,
        "unexpected ready refusal: {:?}",
        problem.code()
    );
    eprintln!("premature Agent ready refused: {}", problem.detail);
    let ids = vec![refused_id, early.event_id.to_string()];
    let after = cleanup_state(database, &agent.key_authorization).await?;
    ensure!(
        before == after,
        "rejected progress changed the published cleanup or completion time"
    );
    let database = database.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let accepted: i64 = db.query_one(
            "SELECT count(*) FROM realm_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE e.envelope->>'event_id'=ANY($1)",
            &[&ids],
        )?.get(0);
        ensure!(accepted == 0, "{accepted} rejected progress events have a Commit");
        Ok(())
    }).await??;
    eprintln!(
        "Agent recovery checkpoint: custodian delegation and wrong cleanup refused; zero accepted events, cleanup Blob and completion time unchanged"
    );
    Ok(())
}

async fn cleanup_state(
    database: &str,
    authorization: &EventId,
) -> Result<(Option<String>, Option<String>, Option<String>)> {
    let database = database.to_owned();
    let authorization = authorization.to_string();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let row = db.query_one(
            "SELECT b.blob_ref,b.cleanup_digest,e.security_completed_at::text FROM content_recovery_episodes e LEFT JOIN content_recovery_cleanup_blobs b USING (authorization_event_ref) WHERE e.authorization_event_ref=$1",
            &[&authorization],
        )?;
        Ok((row.get(0), row.get(1), row.get(2)))
    }).await?
}

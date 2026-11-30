//! A replacement signs its own progress with its issued runtime and frozen PCR cut.
use arkret_event_draft::PcrContentCoverage;
use arkret_models_crypto::{ContentRecoveryCheckpoint, ContentRecoveryState};
use arkret_wire::{BlobRef, CommittedEventView, StreamScanDirection, StreamScanRequestBody};

use super::*;
use crate::harness::CanonicalJsonBody;

pub(super) async fn coverage_head(
    custodian: &TestActorClient,
    inventory: &ContentRecoveryInventory,
) -> Result<arkret_wire::Hash> {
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
            after = Some(original.commit.stream_position);
            if after == Some(cut.stream_position) {
                ensure!(original.commit.commit_id == cut.commit_id);
                break;
            }
        }
    }
    Ok(coverage
        .context("empty PCR coverage")?
        .finish()?
        .pop()
        .context("empty PCR coverage pages")?
        .page_digest)
}

pub(super) async fn pending(
    agent: &AgentRuntimeSession,
    inventory: &ContentRecoveryInventory,
    reference: &BlobRef,
    head: arkret_wire::Hash,
) -> Result<()> {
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
    let signed = arkret_test_kit::sign_verifiable_event(
        event,
        &signer,
        agent.agent_pcr.digest_suite_code().digest_suite(),
    )?
    .expect_verifiable();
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
    Ok(())
}

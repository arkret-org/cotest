//! An issuer can finish its search boundary while its Blob remains held.
//! One isolated prior revision also leaves a projection boundary outstanding.
use ErasureStorageBoundary::{BlobStore, ProjectionStore, SearchIndex};
use arkret_models_kernel::governance::erasure::ErasedClass;

use super::*;

pub(super) async fn seed(home: &Deployment, peer: &Deployment) -> Result<()> {
    let database = feedback::database(peer)?;
    let actor = arkret_wire::ActorId::account(home.account.clone()).to_string();
    let key = format!(
        "event:{}.{}",
        arkret_wire::AccountDataKey::SEARCH_INDEX_MANIFEST,
        "A".repeat(43)
    );
    tokio::task::spawn_blocking(move||->Result<()>{
        let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
        ensure!(db.execute("INSERT INTO account_global_versions(actor_key,channel,item_key,channel_position,revision,valid_until,payload)
          VALUES($1,'account_data_events',$2,1,1,2,'{}')",&[&actor,&key])?==1);
        Ok(())
    }).await?
}

pub(super) async fn verify(
    home: &Deployment,
    peer: &mut Deployment,
    cut: &Cut,
    histories: &std::collections::BTreeMap<arkret_wire::DidCoreId, AuthenticatedServiceResolution>,
    relay: &ServiceRouteRelay,
) -> Result<()> {
    let terminal = cut.ledger.last().context("missing terminal")?;
    let issuer = peer.station.service_id().clone();
    let receiver = histories.get(&issuer).context("missing receiver")?;
    let hold = feedback::wait_for_boundary(peer, terminal, false, Some(BlobStore)).await?;
    let done = feedback::wait_for_boundary(peer, terminal, false, Some(SearchIndex)).await?;
    for item in [&hold, &done] {
        transport::verify_package(&item.package, receiver)?;
        ensure!(
            item.package.receipt.applicable_storage_boundaries
                == [BlobStore, ProjectionStore, SearchIndex]
        );
    }
    ensure!(
        hold.package.receipt.outcome == ErasureAttemptOutcome::BlockedByLegalHold
            && hold.package.receipt.legal_hold_ref.is_some()
            && done.package.receipt.outcome == ErasureAttemptOutcome::Completed
            && done.package.receipt.erased_classes.as_deref()
                == Some([ErasedClass::SearchIndexEntries].as_slice())
    );
    let database = feedback::database(peer)?;
    let actor = arkret_wire::ActorId::account(home.account.clone()).to_string();
    tokio::task::spawn_blocking(move||->Result<()>{
        let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
        ensure!(db.query_one("SELECT EXISTS(SELECT 1 FROM blobs WHERE id='retained-peer-blob' AND legal_hold)
            AND NOT EXISTS(SELECT 1 FROM account_global_versions WHERE actor_key=$1 AND channel='account_data_events')
            AND (SELECT COUNT(*) FROM federation_outbox WHERE endpoint='/_arkret/peer/erasure-receipts')=2",&[&actor])?.get::<_,bool>(0));
        Ok(())
    }).await??;
    check_submissions(relay, home, 0)?;
    feedback::resume_delivery(peer, &hold).await?;
    ensure!(feedback::wait_for_boundary(peer, terminal, true, Some(BlobStore)).await? == hold);
    let first = heap_future(|| holder_status(home, cut, histories)).await?;
    ensure!(!first.feedback_complete() && !first.is_complete()
        && first.legal_holds().eq([&hold.package.receipt])
        && first.missing_issuers().is_some_and(|mut ids|ids.next().is_none())
        && first.missing_boundaries().is_some_and(|slots|slots.eq([(&issuer,ProjectionStore),(&issuer,SearchIndex)])));
    check_submissions(relay, home, 1)?;
    restart(peer).await?;
    ensure!(feedback::wait_for_boundary(peer, terminal, false, Some(SearchIndex)).await? == done);
    feedback::resume_delivery(peer, &done).await?;
    ensure!(feedback::wait_for_boundary(peer, terminal, true, Some(SearchIndex)).await? == done);
    let after = heap_future(|| holder_status(home, cut, histories)).await?;
    ensure!(
        !after.feedback_complete()
            && !after.is_complete()
            && after.status().receipts.len() == 3
            && after.status().receipts.contains(&done.package.receipt)
            && after.legal_holds().eq([&hold.package.receipt])
            && after
                .missing_issuers()
                .is_some_and(|mut ids| ids.next().is_none())
            && after
                .missing_boundaries()
                .is_some_and(|slots| slots.eq([(&issuer, ProjectionStore)]))
    );
    check_submissions(relay, home, 2)?;
    // Observe the actual submission contract for each signed boundary.
    // Both replays per original must leave the verified winner set intact.
    for item in [&hold, &done] {
        heap_future(|| feedback::replay(home, peer, item)).await?;
    }
    check_submissions(relay, home, 6)?;
    ensure!(heap_future(|| holder_status(home, cut, histories)).await? == after);
    println!(
        "[erasure-feedback] retained_blob=1 search_removed=1 frozen_manifest=3 missing_before=2 missing_after=1 worker_sends=2 explicit_replays=4"
    );
    Ok(())
}

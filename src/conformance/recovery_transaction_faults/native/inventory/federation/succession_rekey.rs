//! Two native recoveries of one Human, with an unsubmitted Remove in each Realm.
mod publications;
mod refusals;
use arkret_models_collaboration::authority_commit::MlsGroupStateMaterial;
use arkret_models_collaboration::content_history::ContentRecoverySource;
use arkret_models_collaboration::mls_group_state_material::MlsGroupStateMaterialResponseBody;
use arkret_wire::{Event, MlsCommitSubmission, MlsGroupValue};
pub use publications::{forwarded_member_post_state, forwarded_recovery_post_state};

use super::super::rekey::check_current;
use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::agent_runtime_live::coauth_session_evidence::ActualAgentDeployment;
use crate::scenarios::call_recording_live::material_request;

struct Baseline {
    group: MlsGroupValue,
    original: CommittedEventFullView,
    material: MlsGroupStateMaterialResponseBody,
    leaves: Vec<arkret::MlsVerifiedLeafBinding>,
}

async fn setup(
    owner: &ActualAgentDeployment,
    peer: &ActualAgentDeployment,
) -> Result<(Baseline, arkret::ArkretMlsGroup)> {
    let a = Member::from_client(owner.controller.clone(), owner.account.clone())?;
    let b = Member::from_client(peer.controller.clone(), peer.account.clone())?;
    let (realm, _) =
        availability::create_visible(owner, &[peer], "Overlapping personal recoveries").await?;
    let join = availability::join(peer, owner, &realm).await?;
    let (mut group, ..) = activate(&a, &realm).await?;
    let (joined, original, _) = availability::add_with_join(
        &a,
        &owner.station,
        &b,
        &peer.station,
        &mut group,
        &availability::current(&a, &realm).await?,
        &[&a, &b],
        availability::AdmissionBasis::Preactivation(&join),
    )
    .await?;
    let base = availability::current(&a, &realm).await?;
    let material = a
        .client
        .sdk()
        .self_mls_group_state_material(&material_request(&a, &base, &original)?)
        .await?;
    ensure!(base.current_mls_commit_event_ref == original.event.event_id && base.epoch == 1);
    Ok((
        Baseline {
            group: base,
            original,
            material,
            leaves: group.verified_leaf_bindings()?,
        },
        joined,
    ))
}

async fn recover(
    fixture: &mut CanonicalApiFixture,
    http: &reqwest::Client,
    issuer: &str,
    account: &arkret_wire::AccountId,
    keys: &recovery::RecoveryAuthority,
) -> Result<(Member, ContentRecoveryInventory)> {
    let completed = recovery::prepare_native(fixture, &keys.method, keys.seed)
        .await?
        .submit_native()
        .await?;
    let grant = issue(http, issuer, &completed).await?;
    fixture.client = accepted_client(fixture, &completed, &grant)?;
    let cut = &completed
        .completion
        .completion_attestation
        .device_authorization_event_ref;
    wait_prepared(&fixture.client, cut).await?;
    let (prepared, bytes) = read_document(&fixture.client, cut).await?;
    let inv: ContentRecoveryInventory = serde_json::from_slice(&bytes)?;
    ensure!(
        inv.pcr_cut == *cut
            && inv.replacement == prepared.replacement
            && arkret_canonical::canonical_json_bytes(&inv)? == bytes
    );
    let member = Member::from_client(fixture.client.clone(), account.clone())?;
    ensure!(member.authorize_event_id == inv.authorization_event_ref);
    eprintln!(
        "prepared auth={} position={} inventory={} entries={}",
        inv.authorization_event_ref,
        cut.stream_position,
        arkret_crypto::content_history::recovery_inventory_digest(&inv)?,
        inv.entries.len()
    );
    Ok((member, inv))
}

fn entry<'a>(
    inventory: &'a ContentRecoveryInventory,
    base: &MlsGroupValue,
) -> Result<&'a ContentRecoveryInventoryEntry> {
    let row = inventory
        .entries
        .iter()
        .find(|e| e.effective_scope == base.effective_scope)
        .context("missing Realm in prepared inventory")?;
    ensure!(
        row.genesis_event_ref == base.genesis_event_ref
            && row.base_group_state_ref == base.current_mls_commit_event_ref
            && row.epoch == base.epoch
    );
    Ok(row)
}

fn submission(event: &Event, material: &MlsGroupStateMaterial) -> Result<MlsCommitSubmission> {
    Ok(MlsCommitSubmission {
        mls_group_state_material: Some(material.clone()),
        commit_event: event.clone(),
        welcomes: vec![],
        approval_signatures: None,
        recovery_source: None,
        idempotency_key: arkret_wire::UuidV7::new(uuid::Uuid::now_v7())?,
    })
}

struct Frozen {
    pending: replacement::PendingRemoval,
    request: Vec<u8>,
    source: ContentRecoverySource,
}

async fn freeze(
    member: &Member,
    site: &ArkretServer,
    db: &str,
    first: &ContentRecoveryInventory,
    base: &Baseline,
) -> Result<Frozen> {
    let row = entry(first, &base.group)?;
    ensure!(row.old_leaves.len() == 1);
    let pending = replacement::prepare_removal(
        member,
        site,
        db,
        first,
        row,
        &base.original,
        &base.group,
        &base.leaves,
    )
    .await?;
    let request =
        arkret_canonical::canonical_json_bytes(&submission(&pending.proposal, &pending.public)?)?;
    let (source, _) = original_source(db, &pending.joined, first).await?;
    ensure!(refusals::accepted(db, &pending.proposal).await? == (0, 0, 0));
    eprintln!(
        "first External={} pending Remove={} epoch={}",
        pending.joined.commit.commit_id, pending.proposal.event_id, pending.middle.epoch
    );
    Ok(Frozen {
        pending,
        request,
        source,
    })
}

async fn original_source(
    db: &str,
    view: &CommittedEventFullView,
    inventory: &ContentRecoveryInventory,
) -> Result<(ContentRecoverySource, Vec<u8>)> {
    let event = view.event.event_id.to_string();
    let (source, fact): (Vec<u8>, Vec<u8>) = query(db, move |db| {
        let row = db.query_one(
            "SELECT recovery_source,producer_signer_fact FROM content_recovery_group_commits WHERE event_ref=$1",
            &[&event],
        )?;
        Ok((row.try_get(0)?, row.try_get(1)?))
    }).await?;
    let original: ContentRecoverySource = serde_json::from_slice(&source)?;
    let fact: arkret_models_collaboration::authority_commit::HistoricalProducerSignerFact =
        serde_json::from_slice(&fact)?;
    original.validate_original_binding(&view.event, view.commit.committed_at, &fact)?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&original)? == source
            && original.attestation.replacement == inventory.replacement
            && original.attestation.inventory_digest
                == arkret_crypto::content_history::recovery_inventory_digest(inventory)?
            && fact
                .as_account_device()
                .context("missing Device fact")?
                .key
                .authorization_ref
                == inventory.pcr_cut
    );
    fact.validate_commit_binding(view, view.event.realm_id.digest_suite_code().digest_suite())?;
    arkret_identity::content_scope_cleanup::verify_mls_recovery_source(&original)?;
    Ok((original, source))
}

async fn candidate(
    member: &Member,
    original: &CommittedEventFullView,
    base: &MlsGroupValue,
    material: &MlsGroupStateMaterialResponseBody,
    inventory: &ContentRecoveryInventory,
    digest: &ContentRecoveryInventory,
) -> Result<(MlsCommitSubmission, MlsGroupStateMaterial)> {
    let recovery = ContentRecoveryBinding {
        replacement: inventory.replacement.clone(),
        authorization_event_ref: inventory.authorization_event_ref.clone(),
        base_group_state_ref: original.event.event_id.clone(),
        expected_epoch: base.epoch,
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(digest)?,
    };
    let (pending, event) =
        replacement::external_candidate(member, original, base, material, &recovery).await?;
    let (info, tree) = pending.public_group_state_bytes()?;
    Ok((
        submission(&event, &MlsGroupStateMaterial::from_bytes(&info, &tree))?,
        MlsGroupStateMaterial::from_bytes(&info, &tree),
    ))
}

pub(super) async fn run(
    home: ActualAgentDeployment,
    governor: ActualAgentDeployment,
) -> Result<()> {
    let (local, _) = setup(&home, &governor)
        .await
        .context("establish locally governed Realm")?;
    let (remote, _) = setup(&governor, &home)
        .await
        .context("establish remotely governed Realm")?;
    let db = home
        .station
        .owned_database_url()
        .context("home database")?
        .to_owned();
    let gdb = governor
        .station
        .owned_database_url()
        .context("governor database")?;
    let account = home.account.clone();
    let issuer = home.coauth.base_url().to_owned();
    let http = home.http.clone();
    let mut fixture = CanonicalApiFixture::from_owned(
        home.station,
        home.controller,
        home.http,
        home.endpoints,
        home.oidc_client_id,
    );
    let keys = recovery::prepare_recovery_authority(&fixture.client).await?;
    let (d1, i1) = recover(&mut fixture, &http, &issuer, &account, &keys)
        .await
        .context("first prepared inventory")?;
    let earlier_local = freeze(&d1, &fixture.server, &db, &i1, &local)
        .await
        .context("first local recovery")?;
    let earlier_remote = freeze(&d1, &governor.station, gdb, &i1, &remote)
        .await
        .context("first federated recovery")?;
    let (d2, i2) = recover(&mut fixture, &http, &issuer, &account, &keys)
        .await
        .context("second prepared inventory with unfinished Removes")?;
    ensure!(
        i1.actor_id == i2.actor_id
            && d1.device != d2.device
            && i1.authorization_event_ref != i2.authorization_event_ref
            && i1.pcr_cut.stream_position < i2.pcr_cut.stream_position
            && i1.pcr_cut.stream_ref == i2.pcr_cut.stream_ref
    );
    let auth = i2.authorization_event_ref.to_string();
    let pred = i1.authorization_event_ref.to_string();
    let linked: bool = query(&db, move |db| {
        Ok(db.query_one(
            "SELECT EXISTS(SELECT 1 FROM content_recovery_census_sources WHERE authorization_event_ref=$1
             AND source_kind='predecessor' AND source->>'authorization_event_ref'=$2)",
            &[&auth, &pred],
        )?.try_get(0)?)
    }).await?;
    ensure!(
        linked,
        "successor did not retain the unfinished first recovery"
    );
    let sites = refusals::Sites {
        home: &fixture.server,
        governor: &governor.station,
        home_db: &db,
        governor_db: gdb,
    };
    for (label, base, frozen) in [
        ("self", &remote, &earlier_remote),
        ("local", &local, &earlier_local),
    ] {
        let prior = &frozen.pending;
        let row = entry(&i2, &prior.middle)?;
        ensure!(
            row.old_leaves.len() == 2
                && row.old_leaves.iter().any(|l| l.endpoint == i1.replacement)
        );
        let public = d2
            .client
            .sdk()
            .self_mls_group_state_material(&material_request(&d2, &prior.middle, &prior.joined)?)
            .await?;
        let wrong_i = candidate(&d2, &prior.joined, &prior.middle, &public, &i2, &i1).await?;
        let wrong_base =
            candidate(&d2, &base.original, &base.group, &base.material, &i2, &i2).await?;
        let valid = candidate(&d2, &prior.joined, &prior.middle, &public, &i2, &i2).await?;
        refusals::run(
            &sites,
            label,
            &d1,
            &d2,
            frozen,
            &wrong_i,
            &wrong_base,
            &valid,
        )
        .await
        .with_context(|| format!("{label} succession refusals"))?;
    }
    for (label, authority, store, frozen) in [
        ("remote", &governor.station, gdb, &earlier_remote),
        ("local", &fixture.server, db.as_str(), &earlier_local),
    ] {
        let old = &frozen.pending;
        let row = entry(&i2, &old.middle)?;
        let roster = old.group.verified_leaf_bindings()?;
        let applied = replacement::replace(
            &d2,
            authority,
            store,
            &i2,
            row,
            &old.joined,
            &old.middle,
            &roster,
        )
        .await
        .with_context(|| format!("accept current {label} recovery after refusals"))?;
        check_current(store, &applied.final_state).await?;
        ensure!(applied.final_state.epoch == old.middle.epoch + 2 && applied.indices.len() == 2);
        let leaves = applied.group.verified_leaf_bindings()?;
        ensure!(
            leaves.len() == 2
                && leaves.iter().filter(|l| l.actor_id == d2.actor).count() == 1
                && leaves
                    .iter()
                    .any(|l| l.device_authorize_event_id.as_ref() == Some(&d2.authorize_event_id))
                && row.old_leaves.iter().all(|old| leaves
                    .iter()
                    .all(|l| l.signature_key.as_str() != old.endpoint.signature_key_base64url))
        );
        for view in [&applied.joined, &applied.removed] {
            human::ensure_commit_signed_by(&view.commit, authority)?;
            availability::unique_winner(store, view).await?;
            let (_, bytes) = original_source(store, view, &i2).await?;
            if label == "remote" {
                let id = view.event.event_id.to_string();
                let (origin, ack): (Value, Value) = query(&db, move |db| {
                    let row = db.query_one(
                        "SELECT f.recovery_source_json,f.terminal_outcome_json FROM authority_forward_attempts f
                         JOIN canonical_events e ON e.pk=f.event_pk WHERE e.envelope->>'event_id'=$1",
                        &[&id],
                    )?;
                    Ok((row.try_get(0)?, row.try_get(1)?))
                }).await?;
                ensure!(
                    arkret_canonical::canonical_json_bytes(&origin)? == bytes
                        && ack["commit"] == json!(view.commit)
                );
            }
        }
        ensure!(refusals::accepted(store, &old.proposal).await? == (0, 0, 0));
        eprintln!(
            "{label} winner External={} Remove={} epochs {}->{}->{} old leaves={} old Remove=(0,0,0)",
            applied.joined.commit.commit_id,
            applied.removed.commit.commit_id,
            old.middle.epoch,
            applied.middle.epoch,
            applied.final_state.epoch,
            applied.indices.len()
        );
    }
    Ok(())
}

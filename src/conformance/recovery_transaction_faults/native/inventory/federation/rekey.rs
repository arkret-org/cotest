//! Rekey a governor's Realm from a replacement signed in at its home Station.
use arkret_event_draft::EventPayloadExt as _;
use arkret_wire::{Event, MlsGroupValue};

use super::super::rekey::{check_current, publish, submit, successor};
use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::call_recording_live::material_request;

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    member: &Member,
    old: &Member,
    other: &Member,
    home: &ArkretServer,
    governor: &ArkretServer,
    established: &mut arkret::ArkretMlsGroup,
    genesis: &CommittedEventFullView,
    add: &CommittedEventFullView,
    inventory: &ContentRecoveryInventory,
    old_message: &Event,
    home_db: &str,
    governor_db: &str,
) -> Result<()> {
    let entry = inventory
        .entries
        .iter()
        .find(|item| item.effective_scope == genesis.event.scope_ref)
        .context("foreign Realm missing from preparation")?;
    let first = genesis.event.as_mls_genesis()?;
    let start = MlsGroupValue {
        effective_scope: entry.effective_scope.clone(),
        genesis_event_ref: genesis.event.event_id.clone(),
        cipher_suite: first.cipher_suite,
        current_mls_commit_event_ref: genesis.event.event_id.clone(),
        epoch: 0,
        current_key_access_revision: first.governance_binding.key_access_revision(),
        covered_key_access_revision: first.governance_binding.key_access_revision(),
        public_tree_ref: first.ratchet_tree_ref,
    };
    let base = successor(&start, add)?;
    ensure!(
        entry.genesis_event_ref == start.genesis_event_ref
            && entry.epoch == base.epoch
            && entry.base_group_state_ref == add.event.event_id
            && !entry.old_leaves.is_empty()
    );
    check_current(governor_db, &base).await?;
    let original = accepted_full_view(&member.client, &entry.base_group_state_ref).await?;
    verify_original(&original, other)?;
    ensure!(original == *add);
    let public = member
        .client
        .sdk()
        .self_mls_group_state_material(&material_request(member, &base, &original)?)
        .await
        .context("replacement reading the remote accepted GroupInfo and tree")?;
    let recovery = ContentRecoveryBinding {
        replacement: inventory.replacement.clone(),
        authorization_event_ref: inventory.authorization_event_ref.clone(),
        base_group_state_ref: original.event.event_id.clone(),
        expected_epoch: base.epoch,
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(inventory)?,
    };
    let binding = arkret::MlsGovernanceBindingPayload::new(
        entry.effective_scope.clone(),
        Some(entry.base_group_state_ref.clone()),
        base.epoch,
        base.epoch + 1,
        base.current_key_access_revision,
    )?;
    let candidate = arkret::PreparedMlsRecoveryExternalCommit::prepare(
        member.mls_identity()?,
        &original,
        &public,
        &base,
        &recovery,
        &binding,
    )?;
    let proposal = publish(
        member,
        &original.event,
        base.current_key_access_revision,
        candidate.commit(),
        binding,
        recovery.clone(),
        candidate.public_group_state_bytes()?,
    )
    .await?;
    ensure!(established.install_accepted_commit(&original, &start)? == base.epoch);
    crate::scenarios::agent_runtime_live::install_roster(
        &member.client,
        member.actor.clone(),
        established,
        &original,
        2,
    )
    .await?;
    let prior = established.verified_leaf_bindings()?;
    let (info, tree) = candidate.public_group_state_bytes()?;
    let tracker = arkret::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        entry.effective_scope.canonical_mls_group_id()?.as_str(),
        base.epoch + 1,
    )?;
    let new_leaf = tracker
        .leaves()?
        .into_iter()
        .find(|l| l.signature_key.as_str() == inventory.replacement.signature_key_base64url)
        .context("replacement leaf missing from external candidate")?;
    ensure!(new_leaf.actor_id == member.actor);
    let mut bindings = prior.clone();
    bindings.push(arkret::MlsVerifiedLeafBinding {
        leaf_index: new_leaf.leaf_index,
        actor_id: new_leaf.actor_id,
        endpoint: arkret::MlsEndpointIdentity::human_device(
            member.account.principal_id.clone(),
            member.device.clone(),
        ),
        signature_key: new_leaf.signature_key,
        device_authorize_event_id: Some(member.authorize_event_id.clone()),
    });
    let joined = submit(member, &proposal)
        .await
        .context("remote governor admitting and replaying External Commit")?;
    human::ensure_commit_signed_by(&joined.commit, governor)?;
    let mut group = candidate.install_accepted(&joined, bindings)?;
    let middle = successor(&base, &joined)?;
    check_current(governor_db, &middle).await?;
    let mut indices = Vec::new();
    for old in &entry.old_leaves {
        ensure!(prior.iter().any(|l| l.actor_id == member.actor
            && l.leaf_index == old.leaf_index
            && l.signature_key.as_str() == old.endpoint.signature_key_base64url
            && l.device_authorize_event_id.as_ref()
                == Some(&old.endpoint.authorization_event_ref)));
        indices.push(old.leaf_index);
    }
    let binding = arkret::MlsGovernanceBindingPayload::new(
        entry.effective_scope.clone(),
        Some(joined.event.event_id.clone()),
        middle.epoch,
        middle.epoch + 1,
        middle.current_key_access_revision,
    )?;
    let removal =
        group.remove_members_by_leaf_indices_with_governance_binding(&indices, &binding)?;
    let material = group.pending_public_group_state_bytes(&removal.commit, &binding)?;
    let recovery = ContentRecoveryBinding {
        base_group_state_ref: joined.event.event_id.clone(),
        expected_epoch: middle.epoch,
        ..recovery
    };
    let proposal = publish(
        member,
        &joined.event,
        middle.current_key_access_revision,
        &removal.commit,
        binding,
        recovery,
        material,
    )
    .await?;
    let removed = submit(member, &proposal)
        .await
        .context("remote governor admitting and replaying Remove")?;
    human::ensure_commit_signed_by(&removed.commit, governor)?;
    let final_state = successor(&middle, &removed)?;
    check_current(governor_db, &final_state).await?;
    ensure!(group.install_accepted_commit(&removed, &middle)? == final_state.epoch);
    let (info, tree) = group.public_group_state_bytes()?;
    ensure!(
        final_state.public_tree_ref.as_str()
            == format!("ak:blob:sha256:{}", arkret_canonical::sha256_hex(&tree))
    );
    let final_leaves = arkret::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        entry.effective_scope.canonical_mls_group_id()?.as_str(),
        final_state.epoch,
    )?
    .leaves()?;
    let retained: Vec<_> = prior
        .iter()
        .filter(|l| l.actor_id != member.actor)
        .collect();
    ensure!(
        !retained.is_empty()
            && final_leaves.len() == retained.len() + 1
            && retained
                .iter()
                .all(|l| final_leaves.iter().any(|f| f.actor_id == l.actor_id
                    && f.leaf_index == l.leaf_index
                    && f.signature_key == l.signature_key))
            && final_leaves.iter().any(|l| l.actor_id == member.actor
                && l.signature_key.as_str() == inventory.replacement.signature_key_base64url)
            && entry.old_leaves.iter().all(|old| final_leaves
                .iter()
                .all(|l| l.signature_key.as_str() != old.endpoint.signature_key_base64url))
    );
    let response = old
        .client
        .post("/_arkret/self/events")
        .canonical_json(&arkret_wire::EventAdmissionSubmission::new(
            old_message.clone(),
        ))?
        .send()
        .await?;
    let status = response.status();
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        status.as_u16() == problem.status
            && matches!(
                (status.as_u16(), problem.code()),
                (403, "device_unauthorized") | (409, "device_revoked")
            )
    );
    for db in [home_db, governor_db] {
        let denied = old_message.event_id.to_string();
        let commits = vec![
            joined.commit.commit_id.to_string(),
            removed.commit.commit_id.to_string(),
        ];
        let events = vec![
            joined.event.event_id.to_string(),
            removed.event.event_id.to_string(),
        ];
        let counts:(i64,i64,i64)=query(db,move |db|{
            let row=db.query_one("SELECT (SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=$1),
                (SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=ANY($2) AND state='committed'),
                (SELECT count(*) FROM realm_commits WHERE commit_id=ANY($3))",&[&denied,&events,&commits])?;
            Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?))
        }).await?;
        ensure!(
            counts == (0, 2, 2),
            "unexpected event and commit counts: {counts:?}"
        );
    }
    let mut sources = Vec::new();
    for winner in [&joined, &removed] {
        let id = winner.event.event_id.to_string();
        let (frozen, original, ack): (Value, Value, Value) = query(home_db, move |db| {
            let row=db.query_one("SELECT f.recovery_source_json,f.original_submission_json,f.terminal_outcome_json FROM authority_forward_attempts f
                JOIN canonical_events e ON e.pk=f.event_pk WHERE e.envelope->>'event_id'=$1",&[&id])?;
            Ok((row.try_get(0)?, row.try_get(1)?, row.try_get(2)?))
        }).await?;
        let id = winner.event.event_id.to_string();
        let (signed,fact):(Vec<u8>,Vec<u8>)=query(governor_db,move|db|{
            let row=db.query_one("SELECT recovery_source,producer_signer_fact FROM content_recovery_group_commits WHERE event_ref=$1",&[&id])?;
            Ok((row.get(0),row.get(1)))
        }).await?;
        use arkret_models_collaboration::authority_commit::{
            HistoricalProducerSignerFact, SelfAuthoritySubmitRequestBody,
        };
        let SelfAuthoritySubmitRequestBody::MlsCommit(request) = serde_json::from_value(original)?
        else {
            anyhow::bail!("origin did not retain the submitted MLS unit")
        };
        let source: arkret_models_collaboration::content_history::ContentRecoverySource =
            serde_json::from_value(frozen)?;
        let fact: HistoricalProducerSignerFact = serde_json::from_slice(&fact)?;
        ensure!(
            signed == arkret_canonical::canonical_json_bytes(&source)?
                && request.commit_event == winner.event
                && request.welcomes.is_empty()
                && request.recovery_source.is_none()
                && ack["commit"] == json!(winner.commit)
                && fact
                    .as_account_device()
                    .context("not a Human Device")?
                    .key
                    .authorization_ref
                    == inventory.pcr_cut
        );
        source.validate_original_binding(&winner.event, winner.commit.committed_at, &fact)?;
        fact.validate_commit_binding(
            winner,
            winner.event.realm_id.digest_suite_code().digest_suite(),
        )?;
        arkret_identity::content_scope_cleanup::verify_mls_recovery_source(&source)?;
        sources.push(arkret_canonical::canonical_sha256(&source)?);
    }
    let auth = inventory.authorization_event_ref.to_string();
    let scope = arkret_canonical::canonical_json_string(&entry.effective_scope)?;
    let count:i64=query(governor_db,move|db|Ok(db.query_one("SELECT count(*) FROM content_recovery_group_commits WHERE authorization_event_ref=$1 AND scope_key=$2",&[&auth,&scope])?.get(0))).await?;
    ensure!(count == 2);
    if let Some(dir) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(dir).join("federated-member-rekey.json"),
            serde_json::to_vec_pretty(&json!({
                "home":process_evidence(home.native_process_identity()?)?,"governor":process_evidence(governor.native_process_identity()?)?,
                "prepared_cut":inventory.pcr_cut,"inventory_digest":arkret_crypto::content_history::recovery_inventory_digest(inventory)?,
                "entry":entry,"external_commit":joined.commit,"remove_commit":removed.commit,"new_group":final_state,
                "origin_source_digests":sources,"removed_indices":indices,"retained_members":retained.len(),"old_message":old_message.event_id,
                "old_device_refusal":problem.code(),"events_per_station":2,"governor_recovery_steps":count
            }))?,
        )?;
    }
    Ok(())
}

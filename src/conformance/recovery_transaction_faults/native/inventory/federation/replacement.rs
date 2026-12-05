//! Submit the replacement's RFC External Commit and exact old-leaf Remove.
use arkret::MlsVerifiedLeafBinding;
use arkret_models_collaboration::authority_commit::MlsGroupStateMaterial;
use arkret_models_collaboration::mls_group_state_material::MlsGroupStateMaterialResponseBody;

use super::super::rekey::{check_current, publish, submit, successor};
use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::call_recording_live::material_request;

pub(super) struct Replacement {
    pub group: arkret::ArkretMlsGroup,
    pub joined: CommittedEventFullView,
    pub middle: arkret_wire::MlsGroupValue,
    pub removed: CommittedEventFullView,
    pub final_state: arkret_wire::MlsGroupValue,
    pub indices: Vec<u32>,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn replace(
    member: &Member,
    governor: &ArkretServer,
    governor_db: &str,
    inventory: &ContentRecoveryInventory,
    entry: &ContentRecoveryInventoryEntry,
    original: &CommittedEventFullView,
    base: &arkret_wire::MlsGroupValue,
    prior: &[MlsVerifiedLeafBinding],
) -> Result<Replacement> {
    let pending = prepare_removal(
        member,
        governor,
        governor_db,
        inventory,
        entry,
        original,
        base,
        prior,
    )
    .await?;
    pending.finish(member, governor, governor_db).await
}

pub(super) struct PendingRemoval {
    pub group: arkret::ArkretMlsGroup,
    pub joined: CommittedEventFullView,
    pub middle: arkret_wire::MlsGroupValue,
    pub proposal: arkret_wire::Event,
    pub public: MlsGroupStateMaterial,
    remaining: Vec<MlsVerifiedLeafBinding>,
    indices: Vec<u32>,
}

pub(super) async fn external_candidate(
    member: &Member,
    original: &CommittedEventFullView,
    base: &arkret_wire::MlsGroupValue,
    public: &MlsGroupStateMaterialResponseBody,
    recovery: &ContentRecoveryBinding,
) -> Result<(
    arkret::PreparedMlsRecoveryExternalCommit,
    arkret_wire::Event,
)> {
    let binding = arkret::MlsGovernanceBindingPayload::new(
        base.effective_scope.clone(),
        Some(original.event.event_id.clone()),
        base.epoch,
        base.epoch + 1,
        base.current_key_access_revision,
    )?;
    let candidate = arkret::PreparedMlsRecoveryExternalCommit::prepare(
        member.mls_identity()?,
        original,
        public,
        base,
        recovery,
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
    Ok((candidate, proposal))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn prepare_removal(
    member: &Member,
    governor: &ArkretServer,
    governor_db: &str,
    inventory: &ContentRecoveryInventory,
    entry: &ContentRecoveryInventoryEntry,
    original: &CommittedEventFullView,
    base: &arkret_wire::MlsGroupValue,
    prior: &[MlsVerifiedLeafBinding],
) -> Result<PendingRemoval> {
    let public = member
        .client
        .sdk()
        .self_mls_group_state_material(&material_request(member, base, original)?)
        .await
        .context("replacement reading the remote accepted GroupInfo and tree")?;
    let recovery = ContentRecoveryBinding {
        replacement: inventory.replacement.clone(),
        authorization_event_ref: inventory.authorization_event_ref.clone(),
        base_group_state_ref: original.event.event_id.clone(),
        expected_epoch: base.epoch,
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(inventory)?,
    };
    ensure!(entry.base_group_state_ref == original.event.event_id && entry.epoch == base.epoch);
    let (candidate, proposal) =
        external_candidate(member, original, base, &public, &recovery).await?;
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
    let mut bindings = prior.to_vec();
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
    let joined = submit(
        member,
        &proposal,
        MlsGroupStateMaterial::from_bytes(&info, &tree),
    )
    .await
    .context("remote governor admitting and replaying External Commit")?;
    human::ensure_commit_signed_by(&joined.commit, governor)?;
    let mut group = candidate.install_accepted(&joined, bindings)?;
    let middle = successor(base, &joined)?;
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
    let remaining = group
        .verified_leaf_bindings()?
        .into_iter()
        .filter(|leaf| !indices.contains(&leaf.leaf_index))
        .collect();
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
    let public = MlsGroupStateMaterial::from_bytes(&material.0, &material.1);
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
    Ok(PendingRemoval {
        group,
        joined,
        middle,
        proposal,
        public,
        remaining,
        indices,
    })
}

impl PendingRemoval {
    pub(super) async fn finish(
        self,
        member: &Member,
        governor: &ArkretServer,
        governor_db: &str,
    ) -> Result<Replacement> {
        let Self {
            mut group,
            joined,
            middle,
            proposal,
            remaining,
            indices,
            public,
        } = self;
        let removed = submit(member, &proposal, public)
            .await
            .context("remote governor admitting and replaying Remove")?;
        human::ensure_commit_signed_by(&removed.commit, governor)?;
        let final_state = successor(&middle, &removed)?;
        check_current(governor_db, &final_state).await?;
        ensure!(group.install_accepted_commit(&removed, &middle)? == final_state.epoch);
        group.install_verified_leaf_bindings(remaining)?;
        Ok(Replacement {
            group,
            joined,
            middle,
            removed,
            final_state,
            indices,
        })
    }
}

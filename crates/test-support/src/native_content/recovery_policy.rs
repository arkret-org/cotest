//! Accepted controller recovery recipients shared by native live fixtures.

use anyhow::{Context as _, Result, ensure};
use arkret_models_crypto::*;
use arkret_wire::{AccountId, DidUrl};

pub async fn approved_recovery_policy_submission(
    http: &arkret_http_client::Client,
    event: arkret_wire::Event,
) -> Result<arkret_wire::EventAdmissionSubmission> {
    let description = http
        .describe_for_role(arkret_wire::ServiceKind::Station)
        .await?;
    let authority = description
        .authentication_metadata
        .account_authority
        .context("Station did not declare its Account Authority")?;
    let target =
        arkret_wire::recovery_policy_approval::RecoveryPolicyApprovalRequestBody::for_event(
            &event,
        )?;
    let approval = http
        .with_account_gate(&authority.gate_account_base_url)?
        .issue_recovery_policy_approval(&target)
        .await?;
    let mut submission = arkret_wire::EventAdmissionSubmission::new(event);
    submission.recovery_policy_approval = Some(Box::new(approval));
    Ok(submission)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRecipientRefs {
    pub recovery_policy_ref: RecoveryPolicyRef,
    pub recipient_key_ref: DidUrl,
}

pub fn recovery_recipient_refs(
    account: &AccountId,
    summary: &RecoveryPolicySummary,
) -> Result<RecoveryRecipientRefs> {
    summary.validate_shape()?;
    let policy = summary
        .policy
        .as_ref()
        .context("controller policy original absent")?;
    policy.validate_shape()?;
    let now = arkret_canonical::Timestamp::now();
    ensure!(
        summary.account_id == *account
            && policy.account_id == *account
            && policy.policy_id == summary.policy_id
            && policy.policy_revision == summary.policy_revision
            && policy.not_before.is_none_or(|at| at <= now)
            && policy.expires_at.is_none_or(|at| at > now),
        "controller policy mismatch"
    );
    let mut recipients = policy
        .methods
        .iter()
        .filter_map(|method| match method {
            RecoveryMethod::RecoveryUnlock { keys } => Some(keys),
            _ => None,
        })
        .flatten()
        .filter(|key| {
            key.not_before <= now
                && key.expires_at > now
                && key.revoked_at.is_none_or(|at| at > now)
                && key.backup_hpke.not_before <= now
                && key.backup_hpke.expires_at > now
                && key.backup_hpke.revoked_at.is_none_or(|at| at > now)
                && key
                    .backup_hpke
                    .hpke_suites
                    .contains(&arkret::RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1)
        });
    let recipient = recipients
        .next()
        .context("controller lacks active backup-HPKE recipient")?;
    ensure!(
        recipients.next().is_none(),
        "controller backup-HPKE recipient is ambiguous"
    );
    Ok(RecoveryRecipientRefs {
        recovery_policy_ref: RecoveryPolicyRef {
            policy_id: summary.policy_id.clone(),
            policy_revision: summary.policy_revision,
        },
        recipient_key_ref: recipient.backup_hpke.key_agreement_ref.clone(),
    })
}

/// Read the policy already accepted in the authenticated controller's PCR.
pub async fn controller_recovery_recipient(
    http: &arkret_http_client::Client,
    account: &AccountId,
    trust_domain: &arkret_wire::TrustDomainId,
) -> Result<RecoveryRecipientRefs> {
    let source = http
        .own_station_result_client()?
        .context("native controller source required")?;
    source.check_session()?;
    ensure!(
        source.session()?.account_id() == account && &source.binding().trust_domain == trust_domain,
        "controller recovery policy belongs to another native source"
    );
    let current: RecoveryPolicyStatusView = http.get("/_arkret/self/recovery-policy").await?;
    source.check_session()?;
    current.validate_shape()?;
    ensure!(
        current.account_id.as_ref() == Some(account),
        "recovery policy reader returned another Account"
    );
    recovery_recipient_refs(
        account,
        current
            .active_policy
            .as_ref()
            .context("accepted recovery policy absent")?,
    )
}

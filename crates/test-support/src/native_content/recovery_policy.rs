//! Accepted controller recovery recipients shared by native live fixtures.

use anyhow::{Context as _, Result, ensure};
use arkret_models_crypto::*;
use arkret_wire::{AccountId, DidUrl, ScopeRef};
use serde_json::json;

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

/// This is fixture enrollment through the actual native policy endpoint. It
/// does not grant a new identity or substitute a local policy for acceptance.
#[allow(clippy::too_many_arguments)]
pub async fn ensure_controller_recovery_policy(
    http: &arkret_http_client::Client,
    account: &AccountId,
    pcr: &arkret_wire::RealmId,
    did: &str,
    device_method: &DidUrl,
    trust_domain: &arkret_wire::TrustDomainId,
    signing_key: &ed25519_dalek::SigningKey,
    policy: &RecoveryPolicy,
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
    let previous = current.active_policy;
    if let Some(summary) = &previous
        && let Ok(recovery_recipient) = recovery_recipient_refs(account, summary)
    {
        source.check_session()?;
        return Ok(recovery_recipient);
    }
    ensure!(
        previous.is_none(),
        "existing policy has no usable recovery recipient"
    );
    ensure!(
        &policy.account_id == account
            && &policy.trust_domain == trust_domain
            && &policy.signature_proof.verification_method == device_method,
        "wrong founding policy"
    );
    let issued =
        arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let policy_id = policy.policy_id.to_string();
    let revision = policy.policy_revision;
    let mut event = arkret_event_draft::TypedEventDraft::<arkret_wire::event_spec::PolicySet>::new(
        ScopeRef::Realm {
            realm_id: pcr.clone(),
        },
        arkret_wire::ActorId::account(account.clone()),
        serde_json::from_value(json!({"policy_id":policy_id,"value":policy}))?,
    )?
    .author_with_digest_suite(issued, arkret_canonical::DigestSuite::Sha256)?;
    let signer = arkret_signatures::Ed25519PayloadSigner::new(
        signing_key.clone(),
        arkret_wire::Did::new(did)?,
        device_method.clone(),
    );
    arkret_signatures::sign_event(
        &mut event,
        &signer,
        arkret_signatures::SignEventOptions::new().with_created_at(issued),
    )?;
    let context = arkret_identity::ProducerVerificationContext {
        actor: arkret_wire::ActorId::account(account.clone()),
        verification_method: device_method.clone(),
        public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: signing_key.verifying_key().to_bytes().to_vec(),
        },
        digest_suite: arkret_canonical::DigestSuite::Sha256,
    };
    let submission = arkret_identity::VerifiedSubmission::verify(
        approved_recovery_policy_submission(http, event.into_event()).await?,
        |_| Ok(context.clone()),
    )?;
    source.check_session()?;
    let published = http.submit_recovery_policy(&submission).await?;
    source.check_session()?;
    ensure!(
        published.event_ref == submission.wire().event.event_id
            && published.require_realm_id()? == pcr,
        "recovery policy acceptance names another original"
    );
    let accepted: RecoveryPolicyStatusView = http.get("/_arkret/self/recovery-policy").await?;
    source.check_session()?;
    accepted.validate_shape()?;
    ensure!(
        accepted.account_id.as_ref() == Some(account),
        "accepted policy belongs to another Account"
    );
    let active = accepted
        .active_policy
        .as_ref()
        .context("accepted recovery policy absent")?;
    ensure!(
        active.policy_id.to_string() == policy_id
            && active.policy_revision == revision
            && active.acceptance_basis_ref == published.commit_id,
        "recovery policy changed after publication"
    );
    recovery_recipient_refs(account, active)
}

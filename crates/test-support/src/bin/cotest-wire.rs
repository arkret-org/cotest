//! Thin CLI over `cotest_test_support::wire`.
//!
//! Every command below is one function in that module, called identically by
//! the Rust provisioning code. This file exists so the TypeScript side can
//! reach the same oracle through stdin/stdout.

use anyhow::{Context, Result, bail};
use cotest_test_support::wire::{self, EventDigestMode};
use cotest_test_support::{mls_join_admission, mls_wire};

fn main() -> Result<()> {
    let command = std::env::args().nth(1).context("missing command")?;
    let input = wire::read_stdin_json()?;

    let output = match command.as_str() {
        "canonical-json" => wire::canonical_json(input)?,
        "project-did-core-id" => wire::project_did_core_id(input)?,
        "sha256-canonical-json" => wire::sha256_canonical_json(input)?,
        "applet-service-resolution" => wire::applet_service_resolution(input)?,
        "did-document-digest" => wire::did_document_digest(input)?,
        "did-web-document-url" => wire::did_web_document_url(input)?,
        "event-envelope-proof" => wire::event_proof(input, EventDigestMode::RawCanonicalJson)?,
        "signed-events" => wire::signed_events(input)?,
        "local-message-payload" => wire::local_message_payload(input)?,
        "event-derived-id" => wire::event_derived_id(input)?,
        "historical-human-signer-query" => wire::historical_human_signer_query(input)?,
        "historical-human-signer-fact" => wire::historical_human_signer_fact(input)?,
        "event-envelope-parse" => wire::event_envelope_parse(input)?,
        "content-backup-coverage" => wire::content_backup_coverage(input)?,
        "project-committed-stream-scan" => wire::project_committed_stream_scan(input)?,
        "verify-realm-state-snapshot" => wire::verify_realm_state_snapshot(input)?,
        "verify-human-self-consent-current" => wire::verify_human_self_consent_current(input)?,
        "verify-consent-current" => wire::verify_consent_current(input)?,
        "mimi-consent-proof" => wire::mimi_consent_proof(input)?,
        "mimi-request-consent-proof" => wire::mimi_request_consent_proof(input)?,
        "key-backup-auth-signature" => wire::key_backup_auth_signature(input)?,
        "verify-directory-device" => wire::verify_directory_device(input)?,
        "mls-keypackages" => mls_wire::mls_keypackages(input)?,
        "mls-join-reservation" => mls_join_admission::reservation(input)?,
        "mls-join-commitment" => mls_join_admission::commitment(input)?,
        "mls-join-delegation" => mls_join_admission::delegation(input)?,
        "mls-join-confirm" => mls_join_admission::confirm(input)?,
        "mls-genesis" => mls_wire::mls_genesis(input)?,
        "mls-genesis-material" => mls_wire::mls_group_state_material(input)?,
        "mls-keypackage-claim-request" => mls_wire::mls_keypackage_claim_request(input)?,
        "mls-add-member" => mls_wire::mls_add_member(input)?,
        "mls-welcome-delivery" => mls_wire::mls_welcome_delivery(input)?,
        "mls-install-commit" => mls_wire::mls_install_commit(input)?,
        "mls-join-welcome" => mls_wire::mls_join_welcome(input)?,
        "mls-encrypt-signal" => mls_wire::mls_encrypt_signal(input)?,
        "mls-open-signals" => mls_wire::mls_open_signals(input)?,
        "principal-control-realm-id" => wire::principal_control_realm(input)?,
        "webvh-placeholder-did" => wire::webvh_placeholder_did_command(input)?,
        "webvh-genesis" => wire::webvh_genesis(input)?,
        "realm-actor-inception" => wire::realm_actor_inception(input)?,
        "native-archive-recipient-public-key" => wire::native_archive_recipient_public_key(input)?,
        "applet-realm-actor-replay" => wire::applet_realm_actor_replay(input)?,
        "applet-configuration-delivery" => wire::applet_configuration_delivery(input)?,
        "applet-configuration-candidate" => wire::applet_configuration_candidate(input)?,
        "applet-realm-actor-author" => wire::applet_realm_actor_author(input)?,
        "webvh-verify-log" => wire::webvh_verify_log(input)?,
        "account-handoff-outcome" => wire::account_handoff_response_body(input)?,
        "account-handoff-request" => wire::account_handoff_request(input)?,
        "principal-registration-fixture" => wire::principal_registration_fixture(input)?,
        "identity-creation-register-request" => wire::identity_creation_register_request(input)?,
        "device-pairing-target-proof" => wire::device_pairing_target_proof(input)?,
        "device-pairing-propose" => wire::device_pairing_propose(input)?,
        "device-pairing-confirm" => wire::device_pairing_confirm(input)?,
        "device-pairing-approval" => wire::device_pairing_approval(input)?,
        "human-session-grant-request" => wire::human_session_grant_request(input)?,
        "validate-applet-authority-material" => wire::validate_applet_authority_material(input)?,
        _ => bail!("unknown cotest-wire command {command:?}"),
    };

    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}

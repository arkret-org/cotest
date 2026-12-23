//! Executable conformance for cold-custodied principal identity roots.

use anyhow::{Context, Result, anyhow, bail};
use arkret::identity_root::{
    bip39_identity_recovery_secret, derive_identity_recovery_key_material,
    derive_identity_recovery_key_material_from_bip39,
};
use arkret_event_draft::EventPayloadExt;
use arkret_event_draft::bootstrap::{
    SelfPrincipalPcrCreateInput, build_pcr_genesis_unit, build_self_principal_pcr_create,
};
use arkret_identifiers::{DeviceId, Did, DidCoreId, TrustDomainId, project_did_to_core_id};
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
    DeviceReanchorPayload, device_authorize_payload_digest, typed_device_authorize_payload_digest,
};
use arkret_models_kernel::events_payloads::realm::{
    FoundingDeviceDescriptor, FoundingDeviceHpkeKeyAlgorithm, FoundingDeviceKeyAlgorithm,
    FoundingDeviceKeyPurpose,
};
use arkret_models_kernel::events_payloads::signature::SignatureMaterial;
use arkret_wire::{
    AccountId, Audience, AuthoredEvent, DidUrl, Discoverability, Event, HistoryAccess, JoinRule,
    NonEmptyString, RecoverySessionId,
};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{load_fixture_value, required_str};

pub const PCR_GENESIS_ENTRYPOINT: &str = "ak.suite.identity.pcr_genesis.v1";
const KDF_FIXTURE: &str = "identity-recovery-kdf-fixture.json";
const PCR_GENESIS_FIXTURE: &str = "pcr-genesis-fixture.json";
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRecoveryKdfFixture {
    runner: Value,
    covers_vectors: Vec<String>,
    contract: Value,
    cases: Vec<Value>,
    negative_mutations: Vec<Value>,
    expected_negative_decision: String,
}

pub fn run_identity_recovery_kdf_fixture_suite() -> Result<()> {
    let fixture: IdentityRecoveryKdfFixture =
        serde_json::from_value(load_fixture_value(KDF_FIXTURE)?)?;
    require_vector(
        &fixture.covers_vectors,
        "ak.vector.identity.recovery_kdf.v1",
    )?;
    if fixture.runner.is_null()
        || fixture.contract.is_null()
        || fixture.negative_mutations.is_empty()
        || fixture.expected_negative_decision.trim().is_empty()
    {
        bail!("{KDF_FIXTURE} metadata drifted");
    }
    let cases = &fixture.cases;
    if cases.len() != 2 {
        bail!("{KDF_FIXTURE} must contain the BIP-39 and raw KAT cases");
    }

    for case in cases {
        let name = required_str(case, "case_id")?;
        let input = case
            .get("input")
            .ok_or_else(|| anyhow!("{name} missing input"))?;
        let expected = case
            .get("expected")
            .ok_or_else(|| anyhow!("{name} missing expected"))?;
        let material = match required_str(input, "kind")? {
            "bip39" => {
                let mnemonic = required_str(input, "mnemonic_utf8")?;
                let passphrase = required_str(input, "passphrase_utf8")?;
                let secret = bip39_identity_recovery_secret(mnemonic, passphrase)?;
                compare_hex(
                    name,
                    "recovery_secret_bytes_hex",
                    secret.as_slice(),
                    required_str(input, "recovery_secret_bytes_hex")?,
                )?;
                derive_identity_recovery_key_material_from_bip39(mnemonic, passphrase, 0)?
            }
            "raw" => {
                let secret = hex::decode(required_str(input, "recovery_secret_bytes_hex")?)
                    .with_context(|| format!("{name} invalid recovery_secret_bytes_hex"))?;
                derive_identity_recovery_key_material(&secret, 0)?
            }
            kind => bail!("{name} has unknown recovery secret kind {kind}"),
        };

        compare_hex(
            name,
            "prk_hex",
            &material.prk,
            required_str(expected, "prk_hex")?,
        )?;
        compare_hex(
            name,
            "root_seed_0_hex",
            &material.root_seed,
            required_str(expected, "root_seed_0_hex")?,
        )?;
        compare_hex(
            name,
            "root_seed_1_hex",
            &material.next_root_seed,
            required_str(expected, "root_seed_1_hex")?,
        )?;
        compare_hex(
            name,
            "recovery_proof_seed_hex",
            &material.recovery_proof_seed,
            required_str(expected, "recovery_proof_seed_hex")?,
        )?;
        compare_hex(
            name,
            "backup_hpke_ikm_hex",
            &material.backup_hpke_ikm,
            required_str(expected, "backup_hpke_ikm_hex")?,
        )?;
        compare_hex(
            name,
            "root_public_key_0_hex",
            &material.root_public_key,
            required_str(expected, "root_public_key_0_hex")?,
        )?;
        compare_text(
            name,
            "root_public_key_0_multikey",
            &material.root_public_key_multikey,
            required_str(expected, "root_public_key_0_multikey")?,
        )?;
        compare_hex(
            name,
            "root_public_key_1_hex",
            &material.next_root_public_key,
            required_str(expected, "root_public_key_1_hex")?,
        )?;
        compare_text(
            name,
            "root_public_key_1_multikey",
            &material.next_root_public_key_multikey,
            required_str(expected, "root_public_key_1_multikey")?,
        )?;
        compare_hex(
            name,
            "recovery_proof_public_key_hex",
            &material.recovery_proof_public_key,
            required_str(expected, "recovery_proof_public_key_hex")?,
        )?;
        compare_text(
            name,
            "recovery_proof_public_key_multikey",
            &material.recovery_proof_public_key_multikey,
            required_str(expected, "recovery_proof_public_key_multikey")?,
        )?;
        compare_hex(
            name,
            "backup_hpke_derived_sk_hex",
            &material.backup_hpke_derived_private_key,
            required_str(expected, "backup_hpke_derived_sk_hex")?,
        )?;
        compare_hex(
            name,
            "backup_hpke_serialized_private_key_hex",
            &material.backup_hpke_serialized_private_key,
            required_str(expected, "backup_hpke_serialized_private_key_hex")?,
        )?;
        compare_hex(
            name,
            "backup_hpke_public_key_hex",
            &material.backup_hpke_public_key,
            required_str(expected, "backup_hpke_public_key_hex")?,
        )?;
        compare_text(
            name,
            "backup_hpke_public_key_multikey",
            &material.backup_hpke_public_key_multikey,
            required_str(expected, "backup_hpke_public_key_multikey")?,
        )?;
        compare_text(
            name,
            "root_1_next_key_hash",
            &material.next_root_key_hash,
            required_str(expected, "root_1_next_key_hash")?,
        )?;
    }

    let short_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    if derive_identity_recovery_key_material_from_bip39(short_mnemonic, "", 0).is_ok() {
        bail!("identity recovery accepted a non-24-word BIP-39 mnemonic");
    }
    Ok(())
}

pub fn run_identity_model_generation_fence_suite() -> Result<()> {
    // Generation fencing is now a single PCR directory rule. Its reducer and
    // remote-evidence matrices live in the SDK; this Cotest entrypoint keeps
    // the release gate wired to the canonical genesis/possession KAT and the
    // device re-anchor helpers. The formal identity-root-anchor fixture was
    // retired, so its case matrix is no longer executed here.
    validate_pcr_genesis_helpers()?;
    validate_reanchor_helpers()
}

pub fn run_pcr_genesis_fixture_suite() -> Result<()> {
    let fixture = load_fixture_value(PCR_GENESIS_FIXTURE)?;
    if fixture.pointer("/runner/kind").and_then(Value::as_str) != Some("named_suite")
        || fixture
            .pointer("/runner/entrypoint")
            .and_then(Value::as_str)
            != Some(PCR_GENESIS_ENTRYPOINT)
    {
        bail!("{PCR_GENESIS_FIXTURE} runner drifted");
    }
    let covers: Vec<String> = serde_json::from_value(
        fixture
            .get("covers_vectors")
            .cloned()
            .ok_or_else(|| anyhow!("{PCR_GENESIS_FIXTURE} missing covers_vectors"))?,
    )?;
    require_vector(&covers, "ak.vector.identity.pcr_genesis.v1")?;

    // 1. Founding authorize canonical encoding + digest KAT.
    let authorize_section = fixture
        .get("founding_authorize")
        .ok_or_else(|| anyhow!("{PCR_GENESIS_FIXTURE} missing founding_authorize"))?;
    let authorize_value = authorize_section
        .get("payload")
        .ok_or_else(|| anyhow!("founding_authorize missing payload"))?;
    let authorize_payload: DeviceAuthorizePayload =
        serde_json::from_value(authorize_value.clone())?;
    let authorize_canonical = String::from_utf8(
        arkret_canonical::canonical::canonical_json_bytes(&authorize_payload)?,
    )?;
    compare_text(
        "founding_authorize",
        "canonical_payload_json",
        &authorize_canonical,
        required_str(authorize_section, "canonical_payload_json")?,
    )?;
    let computed_authorize_digest =
        device_authorize_payload_digest(authorize_value, arkret_canonical::DigestSuite::Sha256)?;
    compare_text(
        "founding_authorize",
        "payload_digest",
        &computed_authorize_digest.to_string(),
        required_str(authorize_section, "payload_digest")?,
    )?;

    // 2. Device possession signature transcript + Ed25519 verification + negative tampering.
    let possession = fixture
        .get("device_possession")
        .ok_or_else(|| anyhow!("{PCR_GENESIS_FIXTURE} missing device_possession"))?;
    let possession_obj = possession
        .get("canonical_object")
        .ok_or_else(|| anyhow!("device_possession missing canonical_object"))?;
    let subject_account_id: AccountId = serde_json::from_value(
        possession_obj
            .get("account_id")
            .cloned()
            .ok_or_else(|| anyhow!("device_possession.canonical_object missing account_id"))?,
    )?;
    let signing_input = authorize_payload.device_possession_signature_input(&subject_account_id)?;
    let expected_signing_prefix = format!("{}\n", required_str(possession, "domain")?);
    let actual_possession_json = std::str::from_utf8(
        signing_input
            .strip_prefix(expected_signing_prefix.as_bytes())
            .ok_or_else(|| anyhow!("device possession signing input missing domain prefix"))?,
    )?;
    compare_text(
        "device_possession",
        "canonical_json",
        actual_possession_json,
        required_str(possession, "canonical_json")?,
    )?;
    let possession_digest =
        arkret_canonical::canonical_sha256(possession_obj).map_err(|e| anyhow!("{e}"))?;
    compare_text(
        "device_possession",
        "canonical_json_sha256",
        &possession_digest,
        required_str(possession, "canonical_json_sha256")?,
    )?;
    let device_signature_val = serde_json::to_value(&authorize_payload.device_signature)?;
    let device_signature_str = device_signature_val
        .as_str()
        .ok_or_else(|| anyhow!("device_possession device_signature must be a string"))?;
    compare_text(
        "device_possession",
        "device_signature",
        device_signature_str,
        required_str(possession, "device_signature")?,
    )?;
    arkret_signatures::verify_device_authorize_possession(&authorize_payload, &subject_account_id)
        .map_err(|err| anyhow!("pcr_genesis device_possession verification failed: {err}"))?;
    let mut tampered_authorize = authorize_payload.clone();
    tampered_authorize.authorized_device_generation += 1;
    if arkret_signatures::verify_device_authorize_possession(
        &tampered_authorize,
        &subject_account_id,
    )
    .is_ok()
    {
        bail!("pcr_genesis device_possession verification accepted modified generation");
    }

    // 3. Founding device key digest KAT (bare multikey vs full did:key URI).
    let key_kat = fixture
        .get("founding_device_key_digest_kat")
        .ok_or_else(|| anyhow!("{PCR_GENESIS_FIXTURE} missing founding_device_key_digest_kat"))?;
    let dev_kat = key_kat
        .get("device_key_digest")
        .ok_or_else(|| anyhow!("missing device_key_digest"))?;
    let dev_preimage = required_str(dev_kat, "preimage_utf8")?;
    let dev_digest = sha256_prefixed(dev_preimage.as_bytes());
    compare_text(
        "founding_device_key_digest_kat.device_key_digest",
        "expected",
        &dev_digest,
        required_str(dev_kat, "expected")?,
    )?;
    let noncanon_preimage = required_str(dev_kat, "noncanonical_preimage_utf8")?;
    let noncanon_digest = sha256_prefixed(noncanon_preimage.as_bytes());
    compare_text(
        "founding_device_key_digest_kat.device_key_digest",
        "noncanonical_expected",
        &noncanon_digest,
        required_str(dev_kat, "noncanonical_expected")?,
    )?;
    if dev_digest == noncanon_digest {
        bail!("bare multikey digest collided with did:key URI digest");
    }
    let hpke_kat = key_kat
        .get("hpke_key_digest")
        .ok_or_else(|| anyhow!("missing hpke_key_digest"))?;
    compare_text(
        "founding_device_key_digest_kat.hpke_key_digest",
        "expected",
        &sha256_prefixed(required_str(hpke_kat, "preimage_utf8")?.as_bytes()),
        required_str(hpke_kat, "expected")?,
    )?;

    // 4. Principal registration anchor digest & log entry coherence.
    let prae = fixture
        .get("principal_registration_anchor_evidence")
        .ok_or_else(|| {
            anyhow!("{PCR_GENESIS_FIXTURE} missing principal_registration_anchor_evidence")
        })?;
    let anchor = prae
        .get("anchor")
        .ok_or_else(|| anyhow!("principal_registration_anchor_evidence missing anchor"))?;
    let anchor_digest = arkret_canonical::canonical_sha256(anchor).map_err(|e| anyhow!("{e}"))?;
    compare_text(
        "principal_registration_anchor_evidence",
        "anchor_canonical_json_sha256",
        &anchor_digest,
        required_str(prae, "anchor_canonical_json_sha256")?,
    )?;

    // 5. Initial session request canonical JSON + digest + RFC 7638 JWK thumbprint.
    let isr = fixture
        .get("initial_session_request")
        .ok_or_else(|| anyhow!("{PCR_GENESIS_FIXTURE} missing initial_session_request"))?;
    let isr_val = isr
        .get("value")
        .ok_or_else(|| anyhow!("initial_session_request missing value"))?;
    let isr_canonical =
        String::from_utf8(arkret_canonical::canonical::canonical_json_bytes(isr_val)?)?;
    compare_text(
        "initial_session_request",
        "canonical_json",
        &isr_canonical,
        required_str(isr, "canonical_json")?,
    )?;
    compare_text(
        "initial_session_request",
        "digest",
        &sha256_prefixed(isr_canonical.as_bytes()),
        required_str(isr, "digest")?,
    )?;
    let jwk: arkret_signatures::jwk::JsonWebKey =
        serde_json::from_str(required_str(isr_val, "session_public_key")?)?;
    let jkt = arkret_signatures::dpop_jwk_thumbprint(&jwk)?;
    compare_text(
        "initial_session_request",
        "rfc7638_jkt",
        &jkt,
        required_str(isr, "rfc7638_jkt")?,
    )?;

    // 6. Executable PCR genesis unit & re-anchor helpers + structural mutation inventory check.
    let mutation_count = fixture
        .get("mutation_cases")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if mutation_count == 0 {
        bail!("{PCR_GENESIS_FIXTURE} missing mutation_cases");
    }
    validate_pcr_genesis_helpers()?;
    validate_reanchor_helpers()
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn validate_pcr_genesis_helpers() -> Result<()> {
    let principal_did = Did::new("did:webvh:z6mkfixture:alice.example")?;
    let principal = project_did_to_core_id(&principal_did)?;
    let created_at = "2026-07-15T00:00:00.000Z".parse()?;
    let device_id = DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001")?;
    let device_verification_method =
        DidUrl::new(format!("{principal_did}#{device_id}")).map_err(anyhow::Error::msg)?;
    let device_key = SigningKey::from_bytes(&[0x42; 32]);
    let device_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        &device_key.verifying_key().to_bytes(),
    );
    let device_public_key = arkret_wire::DidKey::new(format!("did:key:{device_multibase}"))
        .map_err(anyhow::Error::msg)?;
    let root_material = [0x24; 32];
    let root_id = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        &SigningKey::from_bytes(&root_material)
            .verifying_key()
            .to_bytes(),
    );
    let hpke = arkret_crypto::identity_root::derive_identity_recovery_key_material(
        &device_key.to_bytes(),
        0,
    )?
    .backup_hpke_public_key;
    let mut cert = arkret_test_kit::endpoint_auth::generation_cert_with_hpke(
        AccountId::new(
            principal.clone(),
            DidCoreId::new("ak:did_core:web:principal.example")?,
        ),
        device_id.clone(),
        arkret_wire::DidUrl::new(format!("did:key:{root_id}#{root_id}"))
            .map_err(anyhow::Error::msg)?,
        root_material,
        device_key.to_bytes(),
        created_at,
        hpke,
    )?;
    let policy = arkret_test_kit::endpoint_auth::bind_founding_policy(
        &mut cert,
        &principal_did,
        TrustDomainId::new("ak:trust_domain:example.net")?,
        device_key.to_bytes(),
        root_material,
    )?;
    let device_signer = arkret_signatures::Ed25519PayloadSigner::new(
        device_key.clone(),
        principal_did.clone(),
        device_verification_method.clone(),
    );
    let hpke_key = arkret_wire::NonEmptyString::new(
        arkret_crypto::identity_root::x25519_public_multikey(&hpke),
    )
    .map_err(anyhow::Error::msg)?;
    let algorithms = cert
        .anchor_algorithms
        .iter()
        .map(|a| arkret_wire::NonEmptyString::new(a).map_err(anyhow::Error::msg))
        .collect::<Result<Vec<_>>>()?;
    let mut authorize_payload = DeviceAuthorizePayload {
        account_generation_certificate: Some(cert),
        endpoint_capability_certificate: None,
        expected_control_commit_id: None,
        expected_device_commit_id: None,
        pairing_proof_context: None,
        pairing_challenge_transcript_digest: None,
        device_id: device_id.clone(),
        device_public_key_did: device_public_key.clone(),
        hpke_key: hpke_key.clone(),
        algorithms: algorithms.clone(),
        device_key_algorithm: non_empty("Ed25519")?,
        authorized_by: DeviceOrPrincipalRef::Principal(principal.clone()),
        scopes: None,
        not_before: created_at,
        expires_at: None,
        authorization_binding_kind: DeviceAuthorizationBindingKind::RegistrationAnchor,
        authorized_device_generation: 1,
        device_signature: SignatureMaterial::NonEmptyString(non_empty("pending")?),
        recovery_session_id: None,
        // `registration_anchor` is one of the three branches that MUST NOT
        // carry an install fence (`device-lifecycle.md` section 5.2.3).
        applet_id: None,
    };
    let subject_account_id = AccountId::new(
        principal.clone(),
        DidCoreId::new("ak:did_core:web:principal.example")?,
    );
    let signature =
        device_key.sign(&authorize_payload.device_possession_signature_input(&subject_account_id)?);
    authorize_payload.device_signature = SignatureMaterial::NonEmptyString(non_empty(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    )?);
    arkret_signatures::verify_device_authorize_possession(&authorize_payload, &subject_account_id)
        .map_err(|error| anyhow!(error.to_string()))?;
    let authorize_value = serde_json::to_value(&authorize_payload)?;
    let descriptor = FoundingDeviceDescriptor {
        descriptor_version: 1,
        device_id: device_id.clone(),
        device_public_key_did: device_public_key,
        device_key_algorithm: FoundingDeviceKeyAlgorithm::Ed25519,
        device_key_purpose: FoundingDeviceKeyPurpose::EventSigningAndMlsIdentity,
        hpke_key,
        hpke_key_algorithm: FoundingDeviceHpkeKeyAlgorithm::X25519,
        algorithms,
        founding_authorize_payload_digest: device_authorize_payload_digest(
            &authorize_value,
            arkret_canonical::DigestSuite::Sha256,
        )?,
    };
    let create = build_self_principal_pcr_create(SelfPrincipalPcrCreateInput {
        principal_id: principal.clone(),
        governance_station_id: DidCoreId::new("ak:did_core:web:principal.example")?,
        principal_did: principal_did.clone(),
        initial_resolution: arkret_models_identity::ResolutionCommitment {
            did: principal_did,
            method_history_head: format!("sha256:{}", "1".repeat(64)),
            version_id: "1-Qmfixture".to_owned(),
        },
        genesis_salt: arkret_wire::GenesisSalt::generate()?,
        trust_domain: TrustDomainId::new("ak:trust_domain:example.net")?,

        founding_device_descriptor: descriptor,
        initial_join_rule: JoinRule::Invite,
        initial_history_access: HistoryAccess::SinceJoin,
        initial_discoverability: Discoverability::InviteOnly,
        created_at,
    })?;
    let root_key = SigningKey::from_bytes(&[0x24; 32]);
    let root_multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(&root_key.verifying_key().to_bytes());
    let root_method = DidUrl::new(format!("did:key:{root_multibase}#{root_multibase}"))
        .map_err(anyhow::Error::msg)?;
    let create = with_native_unit_proof(create.into_event(), &root_method, &root_key)?;
    let realm_id = create.require_realm_id()?;
    let authorize = arkret_wire::test_support::raw_event_at(
        arkret_wire::EventKind::DeviceAuthorize.as_str(),
        arkret_wire::ScopeRef::Realm { realm_id },
        principal.clone(),
        DidCoreId::new("ak:did_core:web:principal.example")?,
        authorize_value,
        created_at,
    )?;
    let authorize = with_native_unit_proof(authorize, &device_verification_method, &device_key)?;
    let initial =
        arkret_test_kit::pcr_genesis::sign_initial_policy(&authorize, policy, &device_signer)?;
    let unit = build_pcr_genesis_unit(create.clone(), authorize.clone(), initial.clone())?;
    unit.validate_ordered_envelopes()?;
    if build_pcr_genesis_unit(authorize.clone(), create.clone(), initial.clone()).is_ok() {
        bail!("PCR genesis accepted a reversed create/authorize unit");
    }
    let mut missing_proof = authorize.clone();
    missing_proof.producer_proof = None;
    if build_pcr_genesis_unit(create.clone(), missing_proof, initial).is_ok() {
        bail!("PCR genesis accepted an unsigned founding authorization");
    }
    if serde_json::from_value::<arkret_wire::PcrGenesisUnit>(json!({"events": [create]})).is_ok() {
        bail!("PCR genesis accepted a partial create-only unit");
    }

    let mut tampered: DeviceAuthorizePayload =
        authorize.typed_payload::<arkret_wire::event_spec::DeviceAuthorize>()?;
    tampered.device_signature = SignatureMaterial::NonEmptyString(non_empty("AA")?);
    if arkret_signatures::verify_device_authorize_possession(&tampered, &subject_account_id).is_ok()
    {
        bail!("PCR genesis accepted a mutated founding-device possession proof");
    }
    Ok(())
}

fn validate_reanchor_helpers() -> Result<()> {
    let fixture = load_fixture_value("security-transaction-resilience-fixture.json")?;
    let value = fixture.pointer("/single_submit_recovery_kat/expected_outcome/recovery_receipt/recovery_unit/events/0/event/payload")
        .ok_or_else(|| anyhow::anyhow!("missing recovery unit reanchor payload"))?.clone();
    let mut legacy = value.clone();
    legacy["account_id"] = value["account_generation_certificate"]["account_id"].clone();
    anyhow::ensure!(serde_json::from_value::<DeviceReanchorPayload>(legacy).is_err());
    let mut uncertified = value.clone();
    uncertified
        .as_object_mut()
        .context("reanchor payload must be an object")?
        .remove("account_generation_certificate");
    anyhow::ensure!(serde_json::from_value::<DeviceReanchorPayload>(uncertified).is_err());
    let payload: DeviceReanchorPayload = serde_json::from_value(value.clone())?;
    // A recovery transaction now commits two consecutive Events. The payload
    // binds the replacement authorization by payload digest; commit references
    // are supplied by the Station only after both Events have been accepted.
    let mut carries_event_id = value.clone();
    carries_event_id["replacement_authorize_event_id"] =
        json!("ak:event:AXlG8yvLUgeROF13vorAuw0LMlE4uhRoHybH_PZB3WFx");
    if serde_json::from_value::<DeviceReanchorPayload>(carries_event_id).is_ok() {
        bail!("device re-anchor accepted a replacement Event id binding");
    }

    validate_generation_fence_is_the_committed_successor(&payload)?;
    validate_recovery_candidate_key_from_frozen_unit()?;

    let mut wrong_certificate = value.clone();
    wrong_certificate["account_generation_certificate"]["device_generation"] = json!(3);
    anyhow::ensure!(serde_json::from_value::<DeviceReanchorPayload>(wrong_certificate).is_err());
    let mut mismatched = value;
    mismatched["new_device_generation"] = json!(3);
    mismatched["account_generation_certificate"]["device_generation"] = json!(3);
    if serde_json::from_value::<DeviceReanchorPayload>(mismatched).is_ok() {
        bail!("device re-anchor accepted a non-successor generation");
    }
    Ok(())
}

/// Local checkpoint for the PCR generation value before and after an atomic
/// recovery transaction. The actual committed result is written by the
/// service's StreamCommit transaction, not this test model.
#[derive(Clone, Debug)]
struct GenerationFenceState {
    current: u64,
    /// The `new_device_generation` declared by the candidate recovery unit.
    declared_by_candidate_reanchors: Vec<u64>,
}

impl GenerationFenceState {
    fn select(&self, wanted: u64) -> Vec<u64> {
        self.declared_by_candidate_reanchors
            .iter()
            .copied()
            .filter(|generation| *generation == wanted)
            .collect()
    }
}

/// This checks the exact successor assertion and stale-generation rejection
/// without pretending to execute the Station's durable commit provider.
fn validate_generation_fence_is_the_committed_successor(
    payload: &DeviceReanchorPayload,
) -> Result<()> {
    if payload.new_device_generation != payload.previous_device_generation + 1 {
        bail!("re-anchor payload no longer declares the immediate successor generation");
    }
    let pending = GenerationFenceState {
        current: payload.previous_device_generation,
        declared_by_candidate_reanchors: vec![payload.new_device_generation],
    };
    if !pending.select(pending.current).is_empty() {
        bail!("a re-anchor declared the already committed generation");
    }
    if pending.select(pending.current + 1) != vec![payload.new_device_generation] {
        bail!("the generation fence did not select the immediate successor");
    }

    let committed = GenerationFenceState {
        current: payload.new_device_generation,
        declared_by_candidate_reanchors: vec![payload.new_device_generation],
    };
    if !committed.select(committed.current + 1).is_empty() {
        bail!("the generation fence did not release after the recovery unit committed");
    }
    Ok(())
}

/// One row of the PCR device directory before the recovery transaction commits.
#[derive(Clone, Debug)]
struct PcrDeviceDirectoryRow {
    device_public_key_did: String,
    verified: bool,
    revoked: bool,
    generation: u64,
}

impl PcrDeviceDirectoryRow {
    /// The signer predicate for an ordinary accepted producer Event.
    fn can_sign_at(&self, current_generation: u64) -> bool {
        self.verified && !self.revoked && self.generation == current_generation
    }
}

/// Fixed vector: both recovery Event signatures use the key frozen by the
/// session, before the replacement device is marked verified.
///
/// `security-transactions.md` section 2.3 step 4 makes the replacement device
/// `active + verified + current generation` when the transaction commits.
/// So requiring an already-verified current-generation row here is not a strict
/// check that happens to fail — it is a circular impossibility: the state it
/// demands is the state this operation produces, and fresh-device recovery can
/// never reach a Standard grant.
///
/// The frozen `(device id, public key)` pair comes from the recovery unit's
/// replacement authorization, and the re-anchor payload's
/// `replacement_authorize_payload_digest` already commits to exactly that
/// payload. Substituting any other key therefore names a different unit, which
/// the vector proves by recomputing the digest.
fn validate_recovery_candidate_key_from_frozen_unit() -> Result<()> {
    let suite = arkret_canonical::DigestSuite::Sha256;
    use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
    let root_seed = [66; 32];
    let original = HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
        station_id: &DidCoreId::new("ak:did_core:web:principal.example")?,
        endpoint: &"https://principal.example/".parse()?,
        root_seed,
        next_root_seed: [67; 32],
        device_seed: [68; 32],
        device_hpke_private_key: [69; 32],
        device_id: DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000d")?,
        genesis_salt: arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .map_err(anyhow::Error::msg)?,
        created_at: "2026-09-14T00:00:00Z".parse()?,
    })?;
    let subject_account_id = original.account;
    let principal = subject_account_id.principal_id.clone();
    let replacement_key = SigningKey::from_bytes(&[23u8; 32]);
    let replacement_public_key = arkret_wire::DidKey::new(format!(
        "did:key:{}",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            &replacement_key.verifying_key().to_bytes()
        )
    ))
    .map_err(anyhow::Error::msg)?;
    let device_id = DeviceId::new("ak:device:019a4100-0000-7000-8000-00000000000a")?;
    let not_before = arkret_canonical::parse_timestamp_canonical("2026-09-15T00:00:00.000Z")?;
    let prefix = original.endpoint_auth_bundle.bundle;
    let hpke = arkret_crypto::identity_root::derive_identity_recovery_key_material(
        &replacement_key.to_bytes(),
        0,
    )?
    .backup_hpke_public_key;
    let cert = garth::endpoint_auth::issue_recovery_generation(
        &prefix,
        garth::endpoint_auth::ReplacementAnchor {
            device_id: device_id.clone(),
            signing_key: replacement_key.verifying_key().to_bytes(),
            hpke_key: hpke,
            algorithms: vec!["ak.hpke_x25519_aead_chacha20poly1305.v1".into()],
        },
        not_before,
        arkret_wire::EndpointAuthorityMethod::DidRoot,
        prefix.generation_entries[0]
            .certificate
            .authority_proof
            .signer_kids[0]
            .clone(),
        &root_seed,
        |bytes| Ok(replacement_key.sign(bytes).to_bytes().to_vec()),
    )?;
    let mut replacement_authorize = DeviceAuthorizePayload {
        account_generation_certificate: Some(cert),
        endpoint_capability_certificate: None,
        expected_control_commit_id: None,
        expected_device_commit_id: None,
        device_id: device_id.clone(),
        device_public_key_did: replacement_public_key.clone(),
        hpke_key: non_empty(arkret_crypto::identity_root::x25519_public_multikey(&hpke))?,
        algorithms: vec![non_empty("ak.hpke_x25519_aead_chacha20poly1305.v1")?],
        device_key_algorithm: non_empty("Ed25519")?,
        authorized_by: DeviceOrPrincipalRef::Principal(principal),
        scopes: None,
        not_before,
        expires_at: None,
        authorization_binding_kind: DeviceAuthorizationBindingKind::PcrRecovery,
        authorized_device_generation: 2,
        device_signature: SignatureMaterial::NonEmptyString(non_empty("pending")?),
        recovery_session_id: Some(RecoverySessionId::new(
            "ak:recovery_session:01904100-0000-7000-8000-000000000002",
        )?),
        pairing_proof_context: None,
        pairing_challenge_transcript_digest: None,
        applet_id: None,
    };
    let signature = replacement_key
        .sign(&replacement_authorize.device_possession_signature_input(&subject_account_id)?);
    replacement_authorize.device_signature = SignatureMaterial::NonEmptyString(non_empty(
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    )?);
    arkret_signatures::verify_device_authorize_possession(
        &replacement_authorize,
        &subject_account_id,
    )
    .map_err(|error| anyhow!(error.to_string()))?;
    let committed_digest = typed_device_authorize_payload_digest(&replacement_authorize, suite)?;

    let previous_generation = 1u64;
    let new_generation = 2u64;
    // Every directory shape reachable before the recovery transaction commits. The
    // replacement row is either absent or present-but-unverified at the
    // outgoing generation; in neither case does the ordinary predicate have a
    // witness, which is the circularity stated as a fact rather than as prose.
    let reachable_directories: [Vec<PcrDeviceDirectoryRow>; 2] = [
        vec![PcrDeviceDirectoryRow {
            device_public_key_did: "did:key:z6MkOutgoingGenerationDevice".to_owned(),
            verified: true,
            revoked: false,
            generation: previous_generation,
        }],
        vec![
            PcrDeviceDirectoryRow {
                device_public_key_did: "did:key:z6MkOutgoingGenerationDevice".to_owned(),
                verified: true,
                revoked: false,
                generation: previous_generation,
            },
            PcrDeviceDirectoryRow {
                device_public_key_did: replacement_authorize
                    .device_public_key_did
                    .as_str()
                    .to_owned(),
                verified: false,
                revoked: false,
                generation: previous_generation,
            },
        ],
    ];
    for directory in &reachable_directories {
        if directory.iter().any(|row| row.can_sign_at(new_generation)) {
            bail!(
                "the ordinary verified-current-generation signer predicate found a witness before the recovery transaction commits"
            );
        }
    }
    // The replacement device's own row may already be staged in the second
    // reachable shape. Naming it explicitly is what rules out the weaker
    // reading of the sentence above — that the predicate fails only because the
    // row is missing, rather than because the row cannot yet be `verified` at
    // the incoming generation.
    let staged = reachable_directories[1]
        .iter()
        .find(|row| {
            row.device_public_key_did == replacement_authorize.device_public_key_did.as_str()
        })
        .context("the reachable directory lost its staged replacement device row")?;
    if staged.verified || staged.can_sign_at(new_generation) {
        bail!("the replacement device was already verified before the transaction verifies it");
    }

    // What the fence froze, and what it is worth. The frozen key is the one the
    // re-anchor payload digest already commits to, so an Event signed by any
    // other key belongs to a different re-anchor unit.
    let frozen_public_key = replacement_authorize.device_public_key_did.clone();
    if frozen_public_key != replacement_public_key {
        bail!("the frozen replacement key is not the one the accepted authorize carries");
    }
    let mut substituted = replacement_authorize.clone();
    substituted.device_public_key_did = arkret_wire::DidKey::new(format!(
        "did:key:{}",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            &SigningKey::from_bytes(&[24; 32]).verifying_key().to_bytes()
        )
    ))
    .map_err(anyhow::Error::msg)?;
    // The typed digest constructor also enforces the certified key binding.
    // Compare the raw canonical digest separately to keep both checks independent.
    anyhow::ensure!(
        substituted.validate_wire_constraints() == Err("device_authorize_endpoint_key_mismatch")
    );
    anyhow::ensure!(typed_device_authorize_payload_digest(&substituted, suite).is_err());
    if sha256_prefixed(&arkret_canonical::canonical_json_bytes(&substituted)?)
        == committed_digest.as_str()
    {
        bail!("substituting the replacement device key left the committed unit digest unchanged");
    }
    Ok(())
}

fn with_native_unit_proof(
    event: Event,
    verification_method: &DidUrl,
    signing_key: &SigningKey,
) -> Result<Event> {
    let suite = arkret_canonical::DigestSuite::Sha256;
    let created_at = event.created_at;
    let realm_id = event.require_realm_id()?.to_string();
    let did = verification_method
        .as_str()
        .split_once('#')
        .ok_or_else(|| anyhow!("native signer method has no DID fragment"))?
        .0;
    let signer = arkret_signatures::Ed25519PayloadSigner::new(
        signing_key.clone(),
        Did::new(did)?,
        verification_method.clone(),
    );
    let mut authored = AuthoredEvent::finalize_with_digest_suite(event, suite)?;
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new()
            .with_created_at(created_at)
            .with_audience(Audience::Single(realm_id)),
    )?;
    let event = authored.into_event();
    let bytes = arkret_canonical::canonical::canonical_json_bytes(&event.digest_payload()?)?;
    let key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: signing_key.verifying_key().to_bytes().to_vec(),
    };
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        event.producer_proof.as_ref().expect("producer proof"),
        &bytes,
        &event.actor_id,
        &key,
        suite,
    )
    .map_err(|error| anyhow!(error.to_string()))?;
    let wrong_key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: SigningKey::from_bytes(&[0x99; 32])
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    if arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        event.producer_proof.as_ref().expect("producer proof"),
        &bytes,
        &event.actor_id,
        &wrong_key,
        suite,
    )
    .is_ok()
    {
        bail!("native unit proof accepted another signing key");
    }
    Ok(event)
}

fn require_vector(covers: &[String], vector: &str) -> Result<()> {
    if !covers.iter().any(|value| value == vector) {
        bail!("fixture does not cover {vector}");
    }
    Ok(())
}

fn compare_hex(name: &str, field: &str, actual: &[u8], expected: &str) -> Result<()> {
    compare_text(name, field, &hex::encode(actual), expected)
}

fn compare_text(name: &str, field: &str, actual: &str, expected: &str) -> Result<()> {
    if actual != expected {
        bail!("{name}.{field} mismatch: expected {expected}, got {actual}");
    }
    Ok(())
}

fn non_empty(value: impl Into<String>) -> Result<NonEmptyString> {
    NonEmptyString::new(value).map_err(anyhow::Error::msg)
}

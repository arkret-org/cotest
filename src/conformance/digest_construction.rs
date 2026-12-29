//! Registered canonical-JSON digest constructions and their known answers.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, anyhow, ensure};
use serde_json::Value;

use super::{
    canonical_json, load_artifact_json, load_fixture_value, required_field, required_str,
    sha256_prefixed, value_array,
};

pub const CANONICAL_JSON_DIGEST_DOMAINS: [&str; 13] = [
    arkret_wire::DomainSeparationId::ACCOUNT_SUBJECT_V1,
    arkret_wire::DomainSeparationId::ACCOUNTABILITY_GRANT_PAYLOAD_V1,
    arkret_wire::DomainSeparationId::ACCOUNTABILITY_SCOPE_SET_V1,
    arkret_wire::DomainSeparationId::AGENT_SESSION_REFRESH_INTENT_V1,
    arkret_wire::DomainSeparationId::CONTACT_INTRODUCTION_EVIDENCE_V1,
    arkret_wire::DomainSeparationId::CONTACT_ROUND_V1,
    arkret_wire::DomainSeparationId::DEVICE_PAIRING_CHALLENGE_V1,
    arkret_wire::DomainSeparationId::DIRECT_CONVERSATION_FOUNDING_UNIT_V1,
    arkret_wire::DomainSeparationId::DIRECT_CONVERSATION_PAIR_KEY_V1,
    arkret_wire::DomainSeparationId::ERASURE_RECEIPT_PAYLOAD_V1,
    arkret_wire::DomainSeparationId::NOTIFICATION_PROJECTION_IDENTITY_V1,
    arkret_wire::DomainSeparationId::PEER_CONTACT_CONTROL_RESULT_V1,
    arkret_wire::DomainSeparationId::SESSION_GRANT_REFRESH_REQUEST_V1,
];

struct Kat {
    transcript: Value,
    canonical: String,
    expected_digest: String,
}

pub fn run_digest_construction_known_answers() -> Result<()> {
    let registry = load_artifact_json("registry/proof-context-registry.json")?;
    let constructions = value_array(
        required_field(&registry, "digest_constructions")?,
        "digest_constructions",
    )?;
    let construction_ids = constructions
        .iter()
        .map(|row| required_str(row, "construction"))
        .collect::<Result<BTreeSet<_>>>()?;

    let kats = load_kats()?;
    ensure!(
        kats.len() == CANONICAL_JSON_DIGEST_DOMAINS.len(),
        "known-answer map does not cover every registered digest domain"
    );

    let rows = value_array(
        required_field(&registry, "domain_separations")?,
        "domain_separations",
    )?;
    for retired in [
        "ak.contact.request_acceptance_core.v1",
        "ak.contact.request_source_checkpoint.v1",
    ] {
        ensure!(
            !rows.iter().any(|r| r["domain"] == retired),
            "retired digest domain {retired} returned"
        );
    }
    let mut executed = BTreeSet::new();
    for row in rows
        .iter()
        .filter(|row| row.get("primitive").and_then(Value::as_str) == Some("canonical_json_sha256"))
    {
        let domain = required_str(row, "domain")?;
        ensure!(
            CANONICAL_JSON_DIGEST_DOMAINS.contains(&domain),
            "unowned canonical_json_sha256 domain {domain}"
        );
        ensure!(executed.insert(domain), "duplicate digest domain {domain}");
        let construction = required_str(row, "digest_construction")?;
        ensure!(
            construction_ids.contains(construction),
            "{domain}: unknown digest construction {construction}"
        );

        let prefix = format!("{domain}\n");
        ensure!(
            hex::encode(prefix.as_bytes()) == required_str(row, "prefix_bytes_hex")?,
            "{domain}: prefix bytes are not recomputed from domain + LF"
        );
        let kat = kats
            .get(domain)
            .ok_or_else(|| anyhow!("{domain}: no executable known answer"))?;
        ensure!(
            canonical_json(&kat.transcript)? == kat.canonical,
            "{domain}: SDK JCS bytes differ from the fixture"
        );
        let mut digest_input = prefix.into_bytes();
        digest_input.extend_from_slice(kat.canonical.as_bytes());
        ensure!(
            sha256_prefixed(&digest_input) == kat.expected_digest,
            "{domain}: digest known answer failed"
        );

        let transcript_keys = kat
            .transcript
            .as_object()
            .ok_or_else(|| anyhow!("{domain}: transcript must be an object"))?
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let binding_fields = value_array(required_field(row, "binding_fields")?, "binding_fields")?
            .iter()
            .map(|field| {
                field
                    .as_str()
                    .map(|field| field.trim_end_matches('?'))
                    .ok_or_else(|| anyhow!("{domain}: binding field must be a string"))
            })
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(
            transcript_keys.is_subset(&binding_fields),
            "{domain}: transcript contains a field outside binding_fields"
        );
    }
    ensure!(
        executed == CANONICAL_JSON_DIGEST_DOMAINS.into_iter().collect(),
        "canonical_json_sha256 domain coverage drifted: {executed:?}"
    );
    Ok(())
}

fn load_kats() -> Result<BTreeMap<String, Kat>> {
    let fixture = load_fixture_value("canonical-json-digest-kat-fixture.json")?;
    let mut kats = BTreeMap::new();
    for case in value_array(required_field(&fixture, "cases")?, "cases")? {
        let domain = required_str(case, "domain")?.to_owned();
        ensure!(
            !kats.contains_key(&domain),
            "duplicate digest vector for {domain}"
        );
        kats.insert(
            domain,
            Kat {
                transcript: required_field(case, "transcript")?.clone(),
                canonical: required_str(case, "canonical_transcript_utf8")?.to_owned(),
                expected_digest: required_str(case, "expected_digest")?.to_owned(),
            },
        );
    }

    let contact = load_fixture_value("contact-round-kat.json")?;
    // Contact rounds now bind the exact signed receipts, including the
    // producer signature. A digest of the unsigned core cannot identify them.
    let producer = required_field(&contact, "producer_signer_kat")?;
    let mut requests = BTreeSet::new();
    for case in value_array(required_field(producer, "cases")?, "cases")? {
        let signed = required_field(case, "signed_object")?;
        let mut unsigned = signed.clone();
        ensure!(
            unsigned
                .as_object_mut()
                .and_then(|v| v.remove("signature"))
                .is_some()
        );
        ensure!(canonical_json(&unsigned)? == required_str(case, "canonical_unsigned")?);
        let digest = required_str(case, "expected_signed_digest")?;
        ensure!(sha256_prefixed(canonical_json(signed)?.as_bytes()) == digest);
        if required_str(case, "schema_def")? == "request_acceptance_receipt" {
            let core = required_field(signed, "core")?;
            ensure!(sha256_prefixed(canonical_json(core)?.as_bytes()) != digest);
            ensure!(requests.insert(digest));
        }
    }
    ensure!(
        requests.len() == 2,
        "expected both request acceptance receipts"
    );
    Ok(kats)
}

//! Same-SCID relocation across three independent native HTTPS origins.

use anyhow::{Result, ensure};
use arkret_models_identity::WebvhRegistrationOperation;
use arkret_signatures::webvh::{
    PrincipalInceptionInput, PrincipalRotationInput, WebvhRelocationInput,
    prepare_principal_inception, prepare_principal_portability_update, prepare_principal_rotation,
    prepare_webvh_relocation,
};
use jiff::SignedDuration;
use serde_json::{Value, json};

use crate::harness::ArkretServer;
use crate::scenarios::_helpers::self_hosted_webvh::MethodHost;

fn public(seed: &[u8; 32]) -> String {
    arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .as_bytes(),
    )
}

fn resign_successor(
    body: &mut WebvhRegistrationOperation,
    previous: &Value,
    seed: &[u8; 32],
) -> Result<()> {
    let mut entry = serde_json::to_value(&body.operation)?;
    entry.as_object_mut().unwrap().remove("proof");
    let previous_version = previous["versionId"].as_str().unwrap();
    entry["versionId"] = json!(previous_version);
    let hash = arkret_signatures::webvh::webvh_entry_hash_multibase(&entry, previous_version)?;
    entry["versionId"] = json!(format!("{}-{hash}", body.sequence.unwrap()));
    let key = public(seed);
    let proof = arkret_signatures::build_eddsa_jcs_2022_proof(
        &entry,
        &ed25519_dalek::SigningKey::from_bytes(seed),
        &format!("did:key:{key}#{key}"),
        arkret_signatures::DataIntegrityProofPurpose::AssertionMethod,
    )?;
    entry["proof"] = json!([proof]);
    body.operation = serde_json::from_value(entry)?;
    Ok(())
}

pub async fn relocation_survives_three_hosts_offline_recovery_and_restart() -> Result<()> {
    let station = ArkretServer::spawn("webvh-relocation-client").await?;
    let mut a = MethodHost::start(&station).await?;
    let mut b = MethodHost::start(&station).await?;
    let mut c = MethodHost::start(&station).await?;
    let at = arkret_canonical::Timestamp::now() - SignedDuration::from_mins(10);
    let a_url = a.base.clone();
    let inception = prepare_principal_inception(&PrincipalInceptionInput {
        principal_endpoint: &a_url,
        local_id: "portable",
        also_known_as: &[],
        version_created_at: at,
        root_seed: &[161; 32],
        next_root_public_key_multibase: &public(&[162; 32]),
        witness_policy: None,
    })?;
    let mut entries = vec![inception.log_entry.clone()];
    let birth: arkret_wire::Did = inception.did.parse()?;
    a.publish(&entries)?;
    ensure!(a.read(&station, &birth).await? == entries);
    // An otherwise correctly signed move cannot enable its own permission.
    let mut late = prepare_principal_rotation(&PrincipalRotationInput {
        did: &inception.did,
        local_id: "portable",
        previous_entries: &entries,
        version_created_at: at + SignedDuration::from_secs(1),
        current_root_seed: &[162; 32],
        next_root_public_key_multibase: &public(&[163; 32]),
        state: &inception.log_entry["state"],
    })?
    .webvh_operation;
    let unknown_alias = inception
        .did
        .replace(":webvh:portable", ":webvh:late-portable");
    late.did = unknown_alias.parse()?;
    let mut late_state: Value = serde_json::from_str(
        &serde_json::to_string(&inception.log_entry["state"])?
            .replace(&inception.did, &unknown_alias),
    )?;
    late_state["alsoKnownAs"] = json!([inception.did]);
    late.operation.insert("state".into(), late_state);
    late.operation.get_mut("parameters").unwrap()["portable"] = json!(true);
    resign_successor(&mut late, &inception.log_entry, &[162; 32])?;
    arkret_identity::verify_did_webvh_entry_controller_proofs(&serde_json::to_value(
        &late.operation,
    )?)?;
    let mut illegal = entries.clone();
    illegal.push(serde_json::to_value(&late.operation)?);
    ensure!(
        arkret_identity::verify_did_webvh_v1_log_and_witness_records(&late.did, &illegal, &[])
            .is_err(),
        "a signed successor cannot enable its own relocation"
    );
    ensure!(a.read(&station, &birth).await? == entries);
    // Portability may be enabled by an earlier valid same-DID successor.
    let enabled = prepare_principal_portability_update(
        &PrincipalRotationInput {
            did: &inception.did,
            local_id: "portable",
            previous_entries: &entries,
            version_created_at: at + SignedDuration::from_secs(1),
            current_root_seed: &[162; 32],
            next_root_public_key_multibase: &public(&[163; 32]),
            state: &inception.log_entry["state"],
        },
        true,
    )?;
    ensure!(
        arkret_identity::verify_did_webvh_v1_log_and_witness_records(
            &birth,
            std::slice::from_ref(&enabled.log_entry),
            &[]
        )
        .is_err()
    );
    entries.push(enabled.log_entry.clone());
    a.publish(&entries)?;
    let scid = inception.did.split(':').nth(2).unwrap();
    let target = |server: &MethodHost| -> Result<String> {
        let base = &server.base;
        let (authority, _) =
            arkret_signatures::webvh::webvh_authority_pair(base.host_str().unwrap(), base.port());
        Ok(format!("did:webvh:{scid}:{authority}:webvh:portable"))
    };
    let b_did = target(&b)?;
    let c_did = target(&c)?;
    let mut current = inception.did.clone();
    a.stop().await;
    for (index, target) in [&b_did, &c_did].into_iter().enumerate() {
        let mut state: Value = serde_json::from_str(
            &serde_json::to_string(&entries.last().unwrap()["state"])?.replace(&current, target),
        )?;
        state["alsoKnownAs"] = json!([current]);
        let moved = prepare_webvh_relocation(&WebvhRelocationInput {
            current_did: &current,
            target_did: target,
            previous_entries: &entries,
            version_created_at: at + SignedDuration::from_secs(index as i64 + 2),
            current_update_seed: &[163 + index as u8; 32],
            next_update_public_key_multibase: &public(&[164 + index as u8; 32]),
            state: &state,
        })?;
        entries.push(moved.log_entry);
        current = target.clone();
        let host = if index == 0 { &b } else { &c };
        host.publish(&entries)?;
        ensure!(host.read(&station, &current.parse()?).await? == entries);
    }
    // The original location comes back behind. Never accept a missing link.
    a.resume().await?;
    ensure!(a.read(&station, &birth).await? == entries[..2]);
    let mut gap = entries[..2].to_vec();
    gap.push(entries.last().unwrap().clone());
    ensure!(a.publish(&gap).is_err());
    for host in [&mut a, &mut b, &mut c] {
        host.publish(&entries)?;
        host.publish(&entries)?;
        host.stop().await;
        host.resume().await?;
    }
    for (host, name) in [(&a, &inception.did), (&b, &b_did), (&c, &c_did)] {
        ensure!(host.read(&station, &name.parse()?).await? == entries);
    }
    let mut fork = entries.clone();
    fork[1]["state"]["id"] = json!(c_did);
    ensure!(a.publish(&fork).is_err());
    ensure!(a.read(&station, &birth).await? == entries);
    let witness_policy = arkret_models_identity::DidWebvhWitnessPolicy {
        threshold: 1,
        witnesses: vec![format!("did:key:{}", public(&[170; 32]))],
    };
    let unwitnessed = prepare_principal_inception(&PrincipalInceptionInput {
        principal_endpoint: &a_url,
        local_id: "unwitnessed",
        also_known_as: &[],
        version_created_at: at,
        root_seed: &[171; 32],
        next_root_public_key_multibase: &public(&[172; 32]),
        witness_policy: Some(&witness_policy),
    })?;
    ensure!(
        arkret_identity::verify_did_webvh_v1_log_and_witness_records(
            &unwitnessed.did.parse()?,
            &[unwitnessed.log_entry],
            &[]
        )
        .is_err(),
        "a controller proof cannot replace required witnesses"
    );
    ensure!(a.read(&station, &birth).await? == entries);
    Ok(())
}

//! A third Station has no role in the trigger, issuance or custody.
use std::path::Path;

use super::*;

async fn read(
    receiver: &ArkretServer,
    auditor: &ArkretServer,
    issuer: &str,
    id: &str,
    status: StatusCode,
) -> Result<Vec<u8>> {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("issuer_id", issuer)
        .finish();
    let path = format!("/_arkret/peer/erasure-receipts/{id}?{query}");
    let request = receiver.signed_peer_get_request(auditor, &path, receiver.service_id())?;
    let response = receiver.http().execute(request).await?;
    ensure!(
        response.status() == status,
        "receipt auditor expected {status}, got {}",
        response.status()
    );
    Ok(response.bytes().await?.to_vec())
}

pub(super) async fn exercise(
    receiver: &ArkretServer,
    auditor: &ArkretServer,
    path: &Path,
    partial: &ErasureReceiptPackage,
    hold: &ErasureReceiptPackage,
    release: &ErasureReceiptPackage,
) -> Result<()> {
    let receipt = &hold.receipt;
    let issuer = receipt.issuer_id.as_str();
    ensure!(
        auditor.service_id() != receiver.service_id() && auditor.service_id() != &receipt.issuer_id
    );
    let unknown = next_receipt_id()?;
    let absent = read(receiver, auditor, issuer, &unknown, StatusCode::NOT_FOUND).await?;
    let problem: arkret_wire::Problem = serde_json::from_slice(&absent)?;
    problem.validate()?;
    ensure!(problem.code() == arkret_wire::ErrorCode::NOT_FOUND);
    let check = |package: &ErasureReceiptPackage, allowed: bool| {
        let id = package.receipt.receipt_id.clone();
        let absent = &absent;
        let expected = json!(package);
        async move {
            let status = if allowed {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            let body = read(receiver, auditor, issuer, &id, status).await?;
            if allowed {
                ensure!(
                    serde_json::from_slice::<Value>(&body)? == expected,
                    "receipt original changed"
                );
            } else {
                ensure!(
                    &body == absent,
                    "hidden and unknown receipt responses differ"
                );
            }
            Ok::<_, anyhow::Error>(())
        }
    };
    check(hold, false).await?;
    let now = arkret_canonical::Timestamp::now();
    let time = |delta| {
        arkret_canonical::format_timestamp_canonical(now + jiff::SignedDuration::from_mins(delta))
    };
    let policy = json!({
        "receiver_id":receiver.service_id(),
        "grants":[{
            "auditor_id":auditor.service_id(),
            "issuer_id":issuer,
            "trigger":receipt.trigger,
            "subject":receipt.subject,
            "access":{"kind":"boundary","storage_boundary":"projection_store"},
            "not_before":time(-5),
            "expires_at":time(5),
        }]
    });
    let install = |value: &Value| -> Result<()> {
        std::fs::write(path, serde_json::to_vec(value)?)?;
        Ok(())
    };
    install(&policy)?;
    check(hold, true).await?;
    check(release, true).await?;
    check(partial, false).await?;
    // Change just the grant. Neither membership in the shared inventory
    // nor the release link can widen another boundary's permission.
    let mut other = policy.clone();
    other["grants"][0]["access"]["storage_boundary"] = json!("service_defined");
    install(&other)?;
    check(partial, true).await?;
    check(hold, false).await?;
    check(release, false).await?;
    for (key, value) in [
        ("not_before", json!(time(1))),
        ("expires_at", json!(time(-1))),
        ("issuer_id", json!(receiver.service_id())),
        ("auditor_id", json!(receiver.service_id())),
        (
            "subject",
            json!({"kind":"event","subject_ref":EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[13;32])}),
        ),
        (
            "trigger",
            json!({"kind":"event","event_id":EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[14;32])}),
        ),
    ] {
        let mut changed = policy.clone();
        changed["grants"][0][key] = value;
        install(&changed)?;
        check(hold, false)
            .await
            .with_context(|| format!("grant mismatch: {key}"))?;
    }
    let mut foreign = policy.clone();
    foreign["receiver_id"] = json!(auditor.service_id());
    install(&foreign)?;
    check(hold, false).await?;
    install(&policy)?;
    check(release, true).await?;
    std::fs::write(path, b"{")?;
    check(release, false).await?;
    install(&policy)?;
    check(release, true).await?;
    std::fs::remove_file(path)?;
    check(release, false).await?;
    println!(
        "[erasure-audit] third_station=1 hidden_equals_unknown=1 separate_originals=2 boundary_rotation=1 identity_and_time_checked=1 revocation_live=1"
    );
    Ok(())
}

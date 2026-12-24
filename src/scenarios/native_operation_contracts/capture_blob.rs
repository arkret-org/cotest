//! The binary part stays frozen across two independent signed deliveries.
use super::*;

const OPERATION: &str = "ak.edge.capture_blob.command.upload.v1";

pub(super) async fn run() -> Result<()> {
    let (result, mut observations) =
        observe(crate::scenarios::call_recording_live::cadra::upload_contract()).await;
    retain_attempt("capture-blob", &observations)?;
    let mut proof = result?;
    let traces = proof["traces"].take();
    let traces = traces.as_array().context("Cadra traces")?;
    ensure!(traces.len() == 2 && traces[0]["wire"] == traces[1]["wire"]);
    for trace in traces {
        let row: cotest_test_support::operation_observation::ObservedOperationExchange =
            serde_json::from_value(trace["exchange"].clone())?;
        ensure!(row.operation_id.as_str() == OPERATION && row.response_status == 200);
        ensure!(
            row.request_body["artifact"] == proof["stored"]["commit"]["artifact"]
                && row.request_body["content"] == proof["stored"]["ciphertext"]
                && row.request_body["stopped_state_commit_id"]
                    == proof["stop"]["commit"]["commit_id"]
                && row.response_body["blob_ref"] == proof["stored"]["commit"]["blob_ref"]
        );
        observations.exchanges.push(row);
    }
    proof["multipart_base64url"] = traces[0]["wire"].clone();
    validate_exchange_schemas(&observations, &[OPERATION])?;
    proof["case"] = json!("capture_blob");
    proof["scope"] = json!([OPERATION]);
    proof["observations"] = serde_json::to_value(observations)?;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("capture-blob.json"),
            serde_json::to_vec_pretty(&proof)?,
        )?;
    }
    println!("native operation contract passed: {OPERATION}");
    Ok(())
}

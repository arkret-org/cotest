//! Native AA authorization is bound to one committed revoke.
use super::*;
use crate::scenarios::_helpers::canonical_api::CanonicalApiFixture;
use crate::scenarios::device_revoke_live::{DeviceAuthor, create};
const SCOPE: [&str; 1] = ["ak.gate.account.device_revoke_approval.command.issue.v1"];

pub(super) async fn run() -> Result<()> {
    let (result,observations)=observe(async {
        let deployment=crate::harness::deployment::actual_agent_deployment_configured("native-device-revoke",false,None,&[]).await?;
        let aa_process=deployment.coauth.server.native_process_identity()?;
        let station_process=deployment.station.native_process_identity()?;
        let http = deployment.http.clone();
        let aa: url::Url = deployment.endpoints.coauth_base_url.parse()?;
        let fixture=CanonicalApiFixture::from_owned(deployment.station,deployment.controller,deployment.http,deployment.endpoints,deployment.oidc_client_id);
        let target=fixture.pair_sibling().await?;
        let target_device_id=target.principal.as_ref().context("accepted sibling custody")?.device_id.clone();
        let author=DeviceAuthor::from_client(&fixture.client)?;
        let (event, intent) = author.revoke_intent(target_device_id.as_str());
        let station = fixture.client.sdk().describe_for_role(arkret_wire::ServiceKind::Station).await?;
        let declared = station.authentication_metadata.account_authority.context("missing Account Authority")?;
        ensure!(declared.origin.as_str().parse::<url::Url>()? == aa, "unbound approval authority");
        let builder = fixture.client.authorize(http.post(aa.join("/_arkret/gate/account/device-revoke-approvals")?));
        let response = cotest_test_support::operation_observation::send_json_exchange(SCOPE[0], builder.json(&intent)).await?;
        let approval: arkret_models_crypto::DeviceRevokeApproval = serde_json::from_value(response)?;
        approval.validate_structural()?;
        ensure!(approval.account_id == intent.account_id && approval.revoke_event_id == event.event_id
                && approval.device_generation == intent.device_generation
                && approval.authorizing_device_id == intent.authorizing_device_id);
        let mut request = arkret_wire::EventAdmissionSubmission::new(event);
        request.device_revoke_approval = Some(Box::new(approval));
        let commit=create(&fixture.client,&request).await?;
        ensure!(create(&fixture.client,&request).await?==commit);
        let target_error=fixture.issue_for_device(&target).await.err().context("revoked target obtained a grant")?;
        let Some(arkret_http_client::Error::Api{error:problem,..})=target_error.downcast_ref::<arkret_http_client::Error>() else{anyhow::bail!("expected API decision: {target_error:#}")};
        ensure!(problem.error_code() == Some(arkret_wire::ErrorCode::EndpointRevokedOrFenced));
        ensure!(problem.status == 409 && problem.recovery_class == arkret_wire::RecoveryClass::ReauthenticateOrRecover);
        let target_denial=problem.diagnostic_code().to_owned();
        ensure!(["device_revoked","device_generation_fenced"].contains(&target_denial.as_str()));
        let revoke=crate::scenarios::mls_lifecycle_live::accepted_full_view(&fixture.client,&request.event.event_id).await?;
        ensure!(revoke.event==request.event && revoke.commit==commit);
        Ok::<_,anyhow::Error>(json!({"request":request,"target_device_id":target_device_id,"target_denial":target_denial,"revoke":revoke,"processes":[aa_process,station_process]}))
    }).await;
    retain_attempt("account-device-revoke", &observations)?;
    let mut evidence = result?;
    validate_exchange_schemas(&observations, &SCOPE)?;
    let sources = [serde_json::from_value(evidence["revoke"].clone())?];
    verify_native_pcr_commits(&observations, &sources)?;
    evidence["case"] = json!("account_device_revoke");
    evidence["scope"] = json!(SCOPE);
    evidence["observations"] = serde_json::to_value(&observations)?;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("account-device-revoke.json"),
            serde_json::to_vec_pretty(&evidence)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}

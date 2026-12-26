use anyhow::Result;
use reqwest::StatusCode;

use crate::fixtures::TestScaffold;
use crate::harness::expect_json;

pub async fn two_sut_instances_are_isolated_and_federation_ready() -> Result<()> {
    // CT-12: fresh_multi spawns two isolated coland processes with
    // distinct service DIDs, ports, and blob roots — see
    // fixtures::scaffold module docs for the full isolation audit.
    let scaffold = TestScaffold::fresh_multi("federation-ready", 2).await?;
    assert_eq!(scaffold.len(), 2);

    let server_a = scaffold.server(0);
    let server_b = scaffold.server(1);

    let describe_a = expect_json(
        server_a
            .http()
            .get(server_a.url("/_arkret/describe?service_kind=station")),
        StatusCode::OK,
    )
    .await?;
    let describe_b = expect_json(
        server_b
            .http()
            .get(server_b.url("/_arkret/describe?service_kind=station")),
        StatusCode::OK,
    )
    .await?;
    assert_ne!(server_a.service_id(), server_b.service_id());
    assert_eq!(describe_a["service_kind"], "station");
    assert_eq!(describe_b["service_kind"], "station");

    // Resolve the original history on each independent Station's own host.
    for (station, peer) in [(&server_a, &server_b), (&server_b, &server_a)] {
        let did = arkret_wire::Did::new(peer.service_did().to_string())?;
        let response = station
            .http()
            .get(peer.url("/.well-known/did.jsonl"))
            .send()
            .await?
            .error_for_status()?;
        let history: Vec<serde_json::Value> = response
            .text()
            .await?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        arkret_signatures::webvh::validate_webvh_history_at(
            &did,
            &history,
            arkret_canonical::Timestamp::now(),
        )?;
        assert_eq!(
            &arkret_wire::project_did_to_core_id(&did)?,
            peer.service_id()
        );
    }

    Ok(())
}

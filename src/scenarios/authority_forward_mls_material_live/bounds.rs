//! Distinguish the local material shape from the complete HTTP body budget.
use arkret_models_collaboration::authority_commit::MlsGroupStateMaterial;
use arkret_wire::ErrorCode;

use super::*;

pub(super) async fn execute() -> Result<CaseExecutionResult> {
    let fixture = load_fixture_value(FIXTURE)?;
    let case = &fixture["cases"][4];
    let name = case["name"].as_str().context("material bound case")?;
    ensure!(name == "member_length_bounds_the_carrier");
    let scene = crate::harness::heap_future(Scene::establish).await?;
    let publication = crate::harness::heap_future(|| scene.publication()).await?;
    let original = MlsGroupStateMaterial::from_bytes(&publication.info, &publication.tree);
    let baseline = scene
        .forward(&publication.event, Some(original.clone()))
        .await?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&baseline)?.len()
            <= case["baseline_max_canonical_body_bytes"]
                .as_u64()
                .context("baseline bound")? as usize
    );
    let variants = case["variants"]
        .as_array()
        .context("material bound variants")?;
    ensure!(variants.len() == 5);
    for variant in variants {
        let variant_name = variant["name"].as_str().context("bound variant")?;
        if variant_name == "both_members_at_the_bound" {
            let zeros = vec![0; 4_194_304];
            let material = MlsGroupStateMaterial::from_bytes(&zeros, &zeros);
            material.validate()?;
            let (info, tree) = material.decode()?;
            ensure!(
                material.group_info_base64url.len() == 5_592_406
                    && material.ratchet_tree_base64url.len() == 5_592_406
                    && info.len() + tree.len() == 8_388_608
            );
        } else {
            ensure!(
                [
                    "group_info_one_byte_over",
                    "ratchet_tree_one_byte_over",
                    "padded_member",
                    "both_members_at_bound_exceed_operation_budget"
                ]
                .contains(&variant_name)
            );
            let mut material = original.clone();
            if variant_name == "padded_member" {
                material.group_info_base64url.push_str("==");
            } else {
                for field in ["group_info", "ratchet_tree"] {
                    if let Some(size) = variant["carried_decoded_bytes"][field].as_u64() {
                        let encoded =
                            arkret_canonical::base64url_encode(vec![0; usize::try_from(size)?]);
                        match field {
                            "group_info" => material.group_info_base64url = encoded,
                            _ => material.ratchet_tree_base64url = encoded,
                        }
                    }
                }
            }
            let body = scene.forward(&publication.event, Some(material)).await?;
            let bytes = arkret_canonical::canonical_json_bytes(&body)?;
            let event_bytes = arkret_canonical::canonical_json_bytes(&publication.event)?.len();
            let oversized = variant_name == "both_members_at_bound_exceed_operation_budget";
            ensure!(event_bytes <= 1_048_576 && bytes.len() <= 16_777_216);
            ensure!((bytes.len() > 8_388_608) == oversized);
            let expected = if oversized {
                ErrorCode::PayloadTooLarge
            } else {
                ErrorCode::SchemaViolation
            };
            ensure!(variant["expected"]["error_code"] == expected.as_str());
            scene
                .peer_outcome(&publication, &body, Some(expected))
                .await?;
            println!(
                "[native-mls-budget] {variant_name} event_bytes={event_bytes} canonical_body_bytes={} wire_bytes={}",
                bytes.len(),
                bytes.len()
            );
        }
        println!("[native-mls-variant] {name}/{variant_name}");
    }
    Ok(CaseExecutionResult {
        case_id: name.into(),
        assertions: variants.len(),
    })
}

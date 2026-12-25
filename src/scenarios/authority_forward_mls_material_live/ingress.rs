//! Malformed forwards reach the native governor with a real origin signature.
use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
};
use arkret_models_identity::ForwardAccountDeviceSignerEvidence;
use arkret_models_kernel::authority_commit::{
    AuthorityForwardBranch, ForwardedAuthorityResponseBody, MlsGroupStateMaterial,
    PeerAuthorityForwardEventRequestBody, PeerAuthorityForwardResponseBody,
    authority_forward_body_digest,
};
use arkret_wire::{ErrorCode, EventAdmissionSubmission};

use super::*;

impl Scene {
    pub(super) async fn forward(
        &self,
        event: &Event,
        material: Option<MlsGroupStateMaterial>,
    ) -> Result<Value> {
        let request = PeerAuthorityForwardEventRequestBody {
            session_anchor_at: None,
            endpoint_auth_bundles: vec![],
            producer_service_resolution: None,
            branch: AuthorityForwardBranch::AuthorityForward,
            event_submission: EventAdmissionSubmission::new(event.clone()),
            mls_group_state_material: material,
            producer_device_evidence: None,
            producer_agent_evidence: None,
            successor_device_evidence: None,
        };
        self.sign_body(event, serde_json::to_value(request)?).await
    }

    pub(super) async fn sign_body(&self, event: &Event, mut request: Value) -> Result<Value> {
        let url = self
            .governor
            .station
            .owned_database_url()
            .context("governor DB")?
            .to_owned();
        let device = self.publisher.device.to_string();
        // Use the real accepted join's source coordinates and service history.
        // The owned origin signs each final candidate, including deliberate faults.
        let value: Value = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            Ok(db.query_one("SELECT jsonb_build_object('archive',e.evidence_json,'endpoint',b.original) FROM forwarded_producer_device_evidence e JOIN endpoint_remote_bundles b ON b.endpoint_bundle_ref=e.evidence_json #>> '{evidence,endpoint_liveness_attestation,endpoint_bundle_ref}' WHERE e.device_id=$1 ORDER BY e.attested_at DESC LIMIT 1", &[&device])?.get(0))
        }).await??;
        let mut evidence: ForwardAccountDeviceSignerEvidence =
            serde_json::from_value(value["archive"]["evidence"].clone())?;
        let entry: arkret_wire::EndpointAuthBundleEntry =
            serde_json::from_value(value["endpoint"].clone())?;
        request["producer_service_resolution"] =
            value["archive"]["producer_service_resolution"].clone();
        request["endpoint_auth_bundles"] = serde_json::json!([value["endpoint"]]);
        let recovered = evidence
            .endpoint_liveness_attestation
            .recover_device_projection(&entry)?;
        ensure!(
            recovered.account_id == self.publisher.account
                && recovered.device_id == self.publisher.device
        );
        evidence.event_authorization.event_id = event.event_id.clone();
        evidence.event_authorization.verification_method = event
            .producer_proof
            .as_ref()
            .context("native producer proof")?
            .verification_method
            .clone();
        evidence.event_authorization.destination_service_id =
            self.governor.station.service_id().clone();
        evidence.event_authorization.forward_body_digest = authority_forward_body_digest(&request)?;
        let attested_at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let expires_at = match recovered.min_chain_cert_expires_at {
            Some(cap) => (attested_at + jiff::SignedDuration::from_secs(30)).min(cap),
            None => attested_at + jiff::SignedDuration::from_secs(30),
        };
        evidence.endpoint_liveness_attestation =
            arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
                evidence
                    .endpoint_liveness_attestation
                    .endpoint_bundle_ref
                    .clone(),
                evidence
                    .endpoint_liveness_attestation
                    .device_authorize_event_id
                    .clone(),
                attested_at,
                expires_at,
                recovered.min_chain_cert_expires_at,
                None,
                evidence
                    .endpoint_liveness_attestation
                    .verification_method
                    .clone(),
                &self.forwarding.station.federation_signing_key()?,
            )?;
        request["producer_device_evidence"] = serde_json::to_value(evidence)?;
        Ok(request)
    }

    pub(super) async fn peer_outcome(
        &self,
        publication: &Publication,
        body: &Value,
        expected: Option<ErrorCode>,
    ) -> Result<()> {
        self.peer_outcome_with_key(publication, body, expected, None)
            .await
    }
    pub(super) async fn peer_outcome_with_key(
        &self,
        publication: &Publication,
        body: &Value,
        expected: Option<ErrorCode>,
        key: Option<arkret_wire::UuidV7>,
    ) -> Result<()> {
        let governor = self
            .governor
            .station
            .owned_database_url()
            .context("governor DB")?;
        let origin = self
            .forwarding
            .station
            .owned_database_url()
            .context("origin DB")?;
        let before = (
            publication_footprint(governor).await?,
            publication_footprint(origin).await?,
        );
        let blobs = self.committed_and_blobs(publication).await?;
        let (status, raw) = self
            .governor
            .station
            .signed_peer_post_with_idempotency_key(
                &self.forwarding.station,
                "/_arkret/peer/events",
                &arkret_canonical::canonical_json_bytes(body)?,
                self.governor.station.service_id(),
                key.map(|v| v.as_uuid().to_string()).as_deref(),
            )
            .await?;
        if let Some(expected) = expected {
            let problem: arkret_wire::Problem = serde_json::from_slice(&raw)
                .with_context(|| format!("{status}: {}", String::from_utf8_lossy(&raw)))?;
            ensure!(
                status.as_u16() == expected.http_status()
                    && problem.status == expected.http_status()
                    && problem.code() == expected.as_str(),
                "expected {expected}, received {status} {problem:?}"
            );
            ensure!(
                serde_json::to_value(&problem)?
                    .get("reason_code")
                    .is_none_or(Value::is_null)
            );
            ensure!(
                before
                    == (
                        publication_footprint(governor).await?,
                        publication_footprint(origin).await?
                    ),
                "refused peer MLS candidate changed accepting state"
            );
            ensure!(self.committed_and_blobs(publication).await? == blobs);
            println!(
                "[native-mls-refusal] forward_body_digest={} http_status={} problem_status={} error_code={} acceptance_unchanged=1 blobs_unchanged=1",
                authority_forward_body_digest(body)?,
                status.as_u16(),
                problem.status,
                problem.code()
            );
        } else {
            ensure!(
                status == StatusCode::OK,
                "native MLS forward failed: {status} {}",
                String::from_utf8_lossy(&raw)
            );
            let outcome: PeerAuthoritySubmitResponseBody = serde_json::from_slice(&raw)
                .with_context(|| {
                    format!("native peer response: {}", String::from_utf8_lossy(&raw))
                })?;
            let request: PeerAuthoritySubmitRequestBody = serde_json::from_value::<
                arkret_models_collaboration::authority_commit::PeerAuthoritySubmitHttpBody,
            >(body.clone())?
            .into_submission(key)?;
            outcome.validate_for_request(&request)?;
            let PeerAuthoritySubmitResponseBody::AuthorityForward(
                PeerAuthorityForwardResponseBody {
                    response_body:
                        ForwardedAuthorityResponseBody::Ordinary(
                            AuthoritySubmitResponseBody::Accepted {
                                status: AuthorityCommitStatus::Committed,
                                commit,
                            },
                        ),
                    ..
                },
            ) = outcome
            else {
                anyhow::bail!("native MLS forward did not commit: {outcome:?}")
            };
            ensure_commit_signed_by(&commit, &self.governor.station)?;
            ensure_same_commit(
                &commit,
                &wait_for_committed(&self.governor.controller, &publication.event.event_id).await?,
            )?;
            ensure!(self.committed_and_blobs(publication).await? == (1, 2));
        }
        Ok(())
    }

    async fn readdress(&self, publication: &mut Publication, suite: &str) -> Result<()> {
        let mut payload = serde_json::to_value(&publication.event.payload)?;
        payload["group_info_ref"] = json!(arkret_wire::BlobRef::from_content_digest(
            &arkret_wire::Hash::new(arkret_canonical::digest_with_suite(
                suite,
                &publication.info
            )?)?
        )?);
        payload["ratchet_tree_ref"] = json!(arkret_wire::BlobRef::from_content_digest(
            &arkret_wire::Hash::new(arkret_canonical::digest_with_suite(
                suite,
                &publication.tree
            )?)?
        )?);
        publication.event = self
            .publisher
            .client
            .author_event(
                publication.realm.as_str(),
                EventKind::MlsGenesis.as_str(),
                payload,
            )
            .await?;
        Ok(())
    }
}

pub(super) async fn execute_ingress_case(index: usize) -> Result<CaseExecutionResult> {
    ensure!(
        [2, 3, 5].contains(&index),
        "unreviewed native MLS case index {index}"
    );
    let fixture = load_fixture_value(FIXTURE)?;
    let case = &fixture["cases"][index];
    let name = case["case_id"].as_str().context("canonical MLS case")?;
    let scene = crate::harness::heap_future(Scene::establish).await?;
    let mut publication = crate::harness::heap_future(|| scene.publication()).await?;
    let variants = case["variants"]
        .as_array()
        .context("canonical MLS variants")?;
    for variant in variants {
        let variant_name = variant["name"].as_str().context("canonical MLS variant")?;
        let mut material = Some(MlsGroupStateMaterial::from_bytes(
            &publication.info,
            &publication.tree,
        ));
        let mut event = publication.event.clone();
        match variant_name {
            "genesis_without_material" => material = None,
            "non_genesis_with_material" => {
                let strand = arkret_wire::StrandId::from_event_id(&event.event_id);
                event = scene
                    .publisher
                    .client
                    .author_event(
                        publication.realm.as_str(),
                        EventKind::MessageCreate.as_str(),
                        crate::harness::message_create_text_payload_for_strand(
                            strand,
                            "invalid material carrier",
                        )?,
                    )
                    .await?;
            }
            "genesis_with_its_material" | "addressed_epoch_zero_state" => {}
            "members_swapped" => {
                material = Some(MlsGroupStateMaterial::from_bytes(
                    &publication.tree,
                    &publication.info,
                ))
            }
            "ratchet_tree_byte_flipped" => {
                let mut tree = publication.tree.clone();
                *tree.last_mut().context("native tree")? ^= 1;
                material = Some(MlsGroupStateMaterial::from_bytes(&publication.info, &tree));
            }
            "refs_under_the_blake3_suite" => {
                scene.readdress(&mut publication, "blake3").await?;
                event = publication.event.clone();
            }
            "addressed_bytes_are_not_a_group_info" => {
                let original_event = publication.event.clone();
                let original_info =
                    std::mem::replace(&mut publication.info, b"not an RFC 9420 GroupInfo".to_vec());
                let original_tree =
                    std::mem::replace(&mut publication.tree, b"not an RFC 9420 tree".to_vec());
                scene.readdress(&mut publication, "sha256").await?;
                let body = scene
                    .forward(
                        &publication.event,
                        Some(MlsGroupStateMaterial::from_bytes(
                            &publication.info,
                            &publication.tree,
                        )),
                    )
                    .await?;
                scene
                    .peer_outcome(&publication, &body, Some(ErrorCode::SchemaViolation))
                    .await?;
                publication.event = original_event;
                publication.info = original_info;
                publication.tree = original_tree;
                println!("[native-mls-variant] {name}/{variant_name}");
                continue;
            }
            other => anyhow::bail!("unreviewed native MLS variant {name}/{other}"),
        }
        let expected = variant["expected"]["error_code"]
            .as_str()
            .map(|code| serde_json::from_value::<ErrorCode>(json!(code)))
            .transpose()?;
        let body = scene.forward(&event, material).await?;
        scene
            .peer_outcome(&publication, &body, expected)
            .await
            .with_context(|| format!("{name}/{variant_name}"))?;
        if variant_name == "refs_under_the_blake3_suite" {
            read_material(
                &scene.governor.station,
                &scene.forwarding.station,
                &publication.event,
                &publication.info,
                &publication.tree,
                0,
            )
            .await?;
            println!("[native-mls-read] blake3_exact_bytes=1 different_ref_refused=1");
        }
        println!("[native-mls-variant] {name}/{variant_name}");
    }
    Ok(CaseExecutionResult {
        case_id: name.to_owned(),
        assertions: variants.len(),
    })
}

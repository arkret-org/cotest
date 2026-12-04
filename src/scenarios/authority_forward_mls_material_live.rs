//! Native publication consumers of the current forwarded MLS material contract.

use anyhow::{Context, Result, ensure};
use arkret::{ArkretMlsGroup, MlsGovernanceBindingPayload};
use arkret_models_collaboration::events_payloads::MlsGenesisCreatorLeafAuthority;
use arkret_models_collaboration::governance::membership_invite::MembershipPayload;
use arkret_models_collaboration::governance::realm_join_intake::RealmJoinIntent;
use arkret_models_collaboration::mls_group_state_material::{
    MlsGroupStateMaterialRequestBody, MlsGroupStateMaterialResponseBody,
};
use arkret_wire::{
    AuthorityCommitStatus, AuthoritySubmitResponseBody, BlobRef, Event, EventKind,
    MlsWelcomeRecipientEndpoint, RealmCommit, RealmId, ScopeRef,
};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::conformance::{CaseExecutionResult, SuiteExecutionResult, load_fixture_value};
use crate::harness::CanonicalJsonBody;
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows;
use crate::scenarios::_helpers::native_account::NativeAccountProvisioner;
use crate::scenarios::agent_runtime_live::{ActualAgentDeployment, actual_agent_deployment};
use crate::scenarios::human_device_producer_live::{
    ensure_commit_signed_by, ensure_same_commit, grant_realm_actions, prepare_join,
    submit_and_expect_commit, wait_for_committed,
};
use crate::scenarios::mls_lifecycle_live::{Member, upload_public_blob};

mod bounds;
mod commits;
mod ingress;

pub const ENTRYPOINT: &str = "ak.suite.federation.authority_forward_mls_material.v1";
pub const FIXTURE: &str = "federation-authority-forward-mls-material-fixture.json";
const GENESIS_CASE: &str = "forwarded_genesis_is_admitted_stored_and_served";
const HOLDING_CASE: &str = "the_forwarding_station_must_hold_both_blobs";

struct Scene {
    governor: ActualAgentDeployment,
    forwarding: ActualAgentDeployment,
    publisher: Member,
}

struct Publication {
    realm: RealmId,
    group: ArkretMlsGroup,
    info: Vec<u8>,
    tree: Vec<u8>,
    event: Event,
}

impl Scene {
    async fn establish() -> Result<Self> {
        ensure!(
            crate::scenarios::_helpers::live_gate::live_services_required(),
            "native forwarded MLS evidence requires independent live services"
        );
        let mut governor = actual_agent_deployment("mls-material-governor").await?;
        let mut forwarding = actual_agent_deployment("mls-material-forwarder").await?;
        ensure!(governor.station.service_id() != forwarding.station.service_id());
        ensure!(governor.station.owned_database_url() != forwarding.station.owned_database_url());
        governor
            .station
            .restart_with_federation_mesh(&[forwarding.station.base_url().to_string()])
            .await?;
        forwarding
            .station
            .restart_with_federation_mesh(&[governor.station.base_url().to_string()])
            .await?;
        let provisioner = NativeAccountProvisioner::new(&forwarding);
        let publisher = Member::provision_native(
            &forwarding.station,
            &provisioner,
            "mlspublisher",
            "ak:device:01904100-0000-7000-8000-000000002502",
        )
        .await?;
        Ok(Self {
            governor,
            forwarding,
            publisher,
        })
    }

    async fn publication(&self) -> Result<Publication> {
        let created = self.governor.controller.create_realm_with(json!({
            "title":"Forwarded MLS material", "public":false, "join_rule":"public",
            "plaintext_visible_services":[self.governor.station.service_id(), self.forwarding.station.service_id()],
        })).await?;
        let realm = RealmId::new(created["realm_id"].as_str().context("native MLS Realm")?)?;
        prepare_join(
            &self.publisher.client,
            realm.as_str(),
            &self.governor.station,
            &format!("ak:request:{}", uuid::Uuid::now_v7()),
            RealmJoinIntent::MemberJoin,
        )
        .await?;
        let join = MembershipPayload::join(
            realm.clone(),
            self.publisher.actor.clone(),
            "native MLS material publisher",
        );
        let joined = self
            .publisher
            .client
            .author_event(
                realm.as_str(),
                EventKind::MemberState.as_str(),
                join.to_value()?,
            )
            .await?;
        let joined_commit = submit_and_expect_commit(
            &self.publisher.client,
            &self.publisher.account,
            self.publisher.device.as_str(),
            &joined,
        )
        .await?;
        ensure_commit_signed_by(&joined_commit, &self.governor.station)?;
        ensure_same_commit(
            &joined_commit,
            &wait_for_committed(&self.publisher.client, &joined.event_id).await?,
        )?;
        let grant = grant_realm_actions(
            &self.governor.controller,
            &self.governor.station,
            realm.as_str(),
            &self.publisher.account,
            &[arkret_wire::CapabilityActionId::MLS_GENESIS],
        )
        .await?;
        ensure_same_commit(
            &grant,
            &wait_for_committed(&self.publisher.client, &grant.event_ref).await?,
        )?;
        let scope = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
        let mut group = self
            .publisher
            .mls_identity()?
            .create_group_with_governance_binding(&scope, &binding)?;
        group.install_local_creator_binding(
            self.publisher.actor.clone(),
            Some(self.publisher.authorize_event_id.clone()),
        )?;
        let leaves = group.verified_leaf_bindings()?;
        let [creator] = leaves.as_slice() else {
            anyhow::bail!("native creator-only MLS group required")
        };
        ensure!(creator.actor_id == self.publisher.actor && creator.leaf_index == 0);
        let authority = MlsGenesisCreatorLeafAuthority {
            leaf_signature_key_base64url: creator.signature_key.clone(),
            endpoint: MlsWelcomeRecipientEndpoint::Device {
                device_id: self.publisher.device.clone(),
            },
            authorization_event_ref: self.publisher.authorize_event_id.clone(),
        };
        authority.validate()?;
        let (info, tree) = group.public_group_state_bytes()?;
        let info_ref = format!("ak:blob:{}", arkret_canonical::sha256_digest(&info));
        let tree_ref = format!("ak:blob:{}", arkret_canonical::sha256_digest(&tree));
        let payload = json!({
            "cipher_suite":"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
            "group_info_ref":info_ref,"ratchet_tree_ref":tree_ref,
            "governance_binding":binding,"creator_leaf_authority":authority,
            "created_at":arkret_canonical::format_timestamp_canonical(chrono::Utc::now()),
        });
        let event = self
            .publisher
            .client
            .author_event(realm.as_str(), EventKind::MlsGenesis.as_str(), payload)
            .await?;
        Ok(Publication {
            realm,
            group,
            info,
            tree,
            event,
        })
    }

    async fn committed_and_blobs(&self, publication: &Publication) -> Result<(i64, i64)> {
        let url = self
            .governor
            .station
            .owned_database_url()
            .context("native governance database")?
            .to_owned();
        let id = publication.event.event_id.to_string();
        let refs = ["group_info_ref", "ratchet_tree_ref"]
            .into_iter()
            .map(|field| {
                publication.event.payload[field]
                    .as_str()
                    .context("signed MLS Blob ref")
                    .map(str::to_owned)
            })
            .collect::<Result<Vec<_>>>()?;
        tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            let row = db.query_one(
                "SELECT (SELECT count(*) FROM realm_commits WHERE commit_json->>'event_ref'=$1), (SELECT count(*) FROM blobs WHERE id=ANY($2))",
                &[&id, &refs],
            )?;
            Ok((row.get(0), row.get(1)))
        }).await?
    }

    async fn hold_info(&self, publication: &Publication) -> Result<()> {
        ensure!(
            upload_public_blob(
                &self.publisher.client,
                &publication.realm,
                &publication.info
            )
            .await?
                == publication.event.payload["group_info_ref"]
                    .as_str()
                    .context("GroupInfo ref")?
        );
        Ok(())
    }

    async fn hold_tree(&self, publication: &Publication) -> Result<()> {
        ensure!(
            upload_public_blob(
                &self.publisher.client,
                &publication.realm,
                &publication.tree
            )
            .await?
                == publication.event.payload["ratchet_tree_ref"]
                    .as_str()
                    .context("tree ref")?
        );
        Ok(())
    }

    async fn refuse_missing_material(&self, publication: &Publication) -> Result<()> {
        let governor_url = self
            .governor
            .station
            .owned_database_url()
            .context("governor database")?;
        let forwarding_url = self
            .forwarding
            .station
            .owned_database_url()
            .context("forwarding database")?;
        let before_governor = acceptance_rows(governor_url).await?;
        let before_forwarding = acceptance_rows(forwarding_url).await?;
        let response = self
            .publisher
            .client
            .post("/_arkret/self/events")
            .canonical_json(&crate::publication::initial_submission(
                publication.event.clone(),
                "",
            )?)?
            .send()
            .await?;
        let status = response.status();
        let problem: arkret_wire::Problem = response.json().await?;
        ensure!(
            status == StatusCode::CONFLICT
                && problem.status == 409
                && problem.code() == "failed_precondition",
            "expected missing-material refusal, got {status} {problem:?}"
        );
        let wire = serde_json::to_value(&problem)?;
        ensure!(wire.get("reason_code").is_none_or(Value::is_null));
        ensure!(
            acceptance_rows(governor_url).await? == before_governor
                && acceptance_rows(forwarding_url).await? == before_forwarding,
            "refused MLS publication changed accepting state"
        );
        ensure!(self.committed_and_blobs(publication).await? == (0, 0));
        let url = forwarding_url.to_owned();
        let id = publication.event.event_id.to_string();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            let count: i64 = db.query_one("SELECT count(*) FROM authority_forward_attempts a JOIN canonical_events e ON e.pk=a.event_pk WHERE e.envelope->>'event_id'=$1", &[&id])?.get(0);
            ensure!(count == 0, "missing material reached the forwarding journal");
            Ok(())
        }).await??;
        Ok(())
    }

    async fn holding_variants(&self) -> Result<CaseExecutionResult> {
        let publication = crate::harness::heap_future(|| self.publication()).await?;
        for name in ["neither_blob_held", "refused_genesis_resubmitted_unchanged"] {
            self.refuse_missing_material(&publication).await?;
            println!("[native-mls-variant] {HOLDING_CASE}/{name}");
        }
        self.hold_info(&publication).await?;
        self.refuse_missing_material(&publication).await?;
        println!("[native-mls-variant] {HOLDING_CASE}/ratchet_tree_not_held");
        self.hold_tree(&publication).await?;
        let mut damaged = publication.tree.clone();
        *damaged.last_mut().context("nonempty native ratchet tree")? ^= 1;
        let damaged_ref =
            upload_public_blob(&self.publisher.client, &publication.realm, &damaged).await?;
        let original_ref = publication.event.payload["ratchet_tree_ref"]
            .as_str()
            .context("original tree ref")?
            .to_owned();
        let url = self
            .forwarding
            .station
            .owned_database_url()
            .context("forwarding database")?
            .to_owned();
        // Inject corruption into the forwarding Station's own local object mapping.
        // The signed Event and the addressed Blob metadata remain unchanged.
        let (url, original_ref, key) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            let key: String = db.query_one("SELECT storage_key FROM blobs WHERE id=$1", &[&original_ref])?.get(0);
            ensure!(db.execute("UPDATE blobs SET storage_key=(SELECT storage_key FROM blobs WHERE id=$2) WHERE id=$1", &[&original_ref, &damaged_ref])? == 1);
            Ok((url, original_ref, key))
        }).await??;
        self.refuse_missing_material(&publication).await?;
        println!("[native-mls-variant] {HOLDING_CASE}/held_bytes_do_not_address_the_ref");
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            ensure!(
                db.execute(
                    "UPDATE blobs SET storage_key=$2 WHERE id=$1",
                    &[&original_ref, &key]
                )? == 1
            );
            Ok(())
        })
        .await??;
        crate::harness::heap_future(|| self.submit(&publication)).await?;
        println!("[native-mls-variant] {HOLDING_CASE}/both_blobs_held");
        Ok(CaseExecutionResult {
            case_id: HOLDING_CASE.to_owned(),
            assertions: 5,
        })
    }

    async fn submit(&self, publication: &Publication) -> Result<RealmCommit> {
        let directory = std::env::var_os("COTEST_ARTIFACT_DIR");
        let before = if directory.is_some() {
            Some(self.submission_diagnostic(publication).await?)
        } else {
            None
        };
        let result = submit_and_expect_commit(
            &self.publisher.client,
            &self.publisher.account,
            self.publisher.device.as_str(),
            &publication.event,
        )
        .await;
        if let Some(directory) = directory {
            let after = self.submission_diagnostic(publication).await?;
            let name = hex::encode(arkret_canonical::sha256_bytes(
                publication.event.event_id.as_str().as_bytes(),
            ));
            let path =
                std::path::PathBuf::from(directory).join(format!("genesis-submission-{name}.json"));
            let bytes = serde_json::to_vec_pretty(&json!({
                "event": publication.event,
                "submission_error": result.as_ref().err().map(|error| format!("{error:#}")),
                "before": before, "after": after, "runtime_evidence_credit": 0,
            }))?;
            use std::io::Write as _;
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)?
                .write_all(&bytes)?;
            println!("[native-mls-genesis-diagnostic] {}", path.display());
        }
        let commit = result?;
        ensure_commit_signed_by(&commit, &self.governor.station)?;
        ensure_same_commit(
            &commit,
            &wait_for_committed(&self.publisher.client, &publication.event.event_id).await?,
        )?;
        ensure_same_commit(
            &commit,
            &wait_for_committed(&self.governor.controller, &publication.event.event_id).await?,
        )?;
        ensure!(self.committed_and_blobs(publication).await? == (1, 2));
        Ok(commit)
    }

    async fn submission_diagnostic(&self, publication: &Publication) -> Result<Value> {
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
        let governor_rows = publication_footprint(governor).await?;
        let origin_rows = publication_footprint(origin).await?;
        let url = origin.to_owned();
        let event = publication.event.event_id.to_string();
        let attempts: Value = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            Ok(db.query_one("SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.event_pk),'[]'::jsonb) FROM authority_forward_attempts a JOIN canonical_events e ON e.pk=a.event_pk WHERE e.envelope->>'event_id'=$1", &[&event])?.get(0))
        }).await??;
        Ok(json!({"governor":governor_rows,"origin":origin_rows,"forward_attempts":attempts}))
    }
}

/// Execute the native Genesis forwarding and material holding groups.
async fn run_genesis_baseline() -> Result<SuiteExecutionResult> {
    let fixture = load_fixture_value(FIXTURE)?;
    ensure!(fixture["runner"]["entrypoint"] == ENTRYPOINT);
    let case = &fixture["cases"][0];
    ensure!(case["name"] == GENESIS_CASE);
    let variants = [
        "forward_with_both_blobs_held",
        "group_state_material_serves_the_carried_bytes",
        "exact_replay_returns_the_original_commit",
    ];
    ensure!(
        case["variants"]
            .as_array()
            .context("canonical MLS baseline")?
            .iter()
            .map(|v| v["name"].as_str().unwrap_or(""))
            .collect::<Vec<_>>()
            == variants
    );
    let scene = crate::harness::heap_future(Scene::establish).await?;
    let publication = crate::harness::heap_future(|| scene.publication()).await?;
    scene.hold_info(&publication).await?;
    scene.hold_tree(&publication).await?;
    ensure!(scene.committed_and_blobs(&publication).await? == (0, 0));
    let commit = crate::harness::heap_future(|| scene.submit(&publication)).await?;
    println!("[native-mls-variant] {GENESIS_CASE}/{}", variants[0]);
    let scope = ScopeRef::Realm {
        realm_id: publication.realm.clone(),
    };
    let request = MlsGroupStateMaterialRequestBody {
        realm_id: publication.realm.clone(),
        effective_scope: scope.clone(),
        mls_group_id: scope.canonical_mls_group_id()?,
        epoch: 0,
        group_state_event_id: publication.event.event_id.clone(),
        caller_actor_id: None,
        target_commit_event_ref: None,
        target_epoch: None,
        group_info_ref: serde_json::from_value::<BlobRef>(
            publication.event.payload["group_info_ref"].clone(),
        )?,
        ratchet_tree_ref: serde_json::from_value::<BlobRef>(
            publication.event.payload["ratchet_tree_ref"].clone(),
        )?,
        max_response_bytes: None,
    };
    let (status, body) = scene
        .governor
        .station
        .signed_peer_post(
            &scene.forwarding.station,
            "/_arkret/peer/mls/group-state-material",
            &arkret_canonical::canonical_json_bytes(&request)?,
            scene.governor.station.service_id(),
        )
        .await?;
    ensure!(
        status == StatusCode::OK,
        "native peer material read failed: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let response: MlsGroupStateMaterialResponseBody = serde_json::from_slice(&body)?;
    let material = response.validate_for_request(&request)?;
    ensure!(
        material.group_info_bytes == publication.info
            && material.ratchet_tree_bytes == publication.tree
    );
    ensure!(publication.group.epoch() == 0);
    println!("[native-mls-variant] {GENESIS_CASE}/{}", variants[1]);
    let gov_url = scene
        .governor
        .station
        .owned_database_url()
        .context("governance URL")?;
    let member_url = scene
        .forwarding
        .station
        .owned_database_url()
        .context("forwarding URL")?;
    // The initial acceptance enqueues asynchronous replication. Observe its
    // completion before taking the replay baseline, so the original delivery
    // cannot be mistaken for a second acceptance or fanout caused by replay.
    wait_for_initial_fanout(gov_url, &commit, scene.forwarding.station.service_id()).await?;
    let before_gov = publication_footprint(gov_url).await?;
    let before_member = publication_footprint(member_url).await?;
    let response = scene
        .publisher
        .client
        .post("/_arkret/self/events")
        .canonical_json(&crate::publication::initial_submission(
            publication.event.clone(),
            "",
        )?)?
        .send()
        .await?;
    let status = response.status();
    let value: Value = response.json().await?;
    ensure!(
        status == StatusCode::OK,
        "native exact MLS replay failed: {status} {value}"
    );
    let result: AuthoritySubmitResponseBody = serde_json::from_value(value)?;
    ensure!(
        matches!(result, AuthoritySubmitResponseBody::Accepted {status: AuthorityCommitStatus::Duplicate, commit: ref same, ..} if same == &commit)
    );
    let after_gov = publication_footprint(gov_url).await?;
    let after_member = publication_footprint(member_url).await?;
    if let Some(directory) = std::env::var_os("COTEST_ARTIFACT_DIR") {
        let changed = |before: &Value, after: &Value| {
            before["acceptance"]
                .as_object()
                .unwrap()
                .iter()
                .filter_map(|(name, value)| {
                    (after["acceptance"].get(name) != Some(value)).then_some(name.clone())
                })
                .collect::<Vec<_>>()
        };
        let tables = json!({"governor": changed(&before_gov, &after_gov), "origin": changed(&before_member, &after_member)});
        let path = std::path::PathBuf::from(directory).join("genesis-replay-footprint.json");
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&json!({
                "event": publication.event, "response": result,
                "before":{"governor":before_gov,"origin":before_member},
                "after":{"governor":after_gov,"origin":after_member},
                "changed_tables": tables,
            }))?,
        )?;
        println!(
            "[native-mls-replay-diagnostic] {tables} artifact={}",
            path.display()
        );
    }
    ensure!(
        after_gov == before_gov && after_member == before_member,
        "native Genesis replay changed a publication footprint"
    );
    ensure!(scene.committed_and_blobs(&publication).await? == (1, 2));
    println!("[native-mls-variant] {GENESIS_CASE}/{}", variants[2]);
    drop(scene);
    let holding_scene = crate::harness::heap_future(Scene::establish).await?;
    let holding = crate::harness::heap_future(|| holding_scene.holding_variants()).await?;
    let reviewed = [GENESIS_CASE, HOLDING_CASE];
    for (index, expected) in [
        variants.as_slice(),
        [
            "neither_blob_held",
            "refused_genesis_resubmitted_unchanged",
            "ratchet_tree_not_held",
            "held_bytes_do_not_address_the_ref",
            "both_blobs_held",
        ]
        .as_slice(),
    ]
    .into_iter()
    .enumerate()
    {
        let case = &fixture["cases"][index];
        ensure!(case["name"] == reviewed[index]);
        ensure!(
            case["variants"]
                .as_array()
                .context("canonical MLS variants")?
                .iter()
                .map(|v| v["name"].as_str().unwrap_or(""))
                .collect::<Vec<_>>()
                == expected
        );
    }
    Ok(SuiteExecutionResult {
        entrypoint: ENTRYPOINT,
        fixture: FIXTURE,
        cases: vec![
            CaseExecutionResult {
                case_id: GENESIS_CASE.to_owned(),
                assertions: 3,
            },
            holding,
        ],
    })
}

/// Every result must complete its own native consumers before receiving credit.
pub async fn run_reviewed_cases() -> Result<SuiteExecutionResult> {
    // Keep the failing Commit group's setup before the independent worlds,
    // while retaining canonical case order in the returned evidence.
    let commits = crate::harness::heap_future(commits::execute).await?;
    let mut result = crate::harness::heap_future(run_genesis_baseline).await?;
    let bounds = crate::harness::heap_future(bounds::execute).await?;
    for index in [2, 3, 5] {
        result
            .cases
            .push(crate::harness::heap_future(|| ingress::execute_ingress_case(index)).await?);
    }
    result.cases.insert(4, bounds);
    result.cases.push(commits);
    Ok(result)
}

async fn publication_footprint(url: &str) -> Result<Value> {
    let acceptance = acceptance_rows(url).await?;
    let url = url.to_owned();
    let blobs: Value = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        Ok(db
            .query_one(
                "SELECT coalesce(jsonb_agg(to_jsonb(b) ORDER BY id),'[]'::jsonb) FROM blobs b",
                &[],
            )?
            .get(0))
    })
    .await??;
    Ok(json!({"acceptance": acceptance, "blobs": blobs}))
}

async fn wait_for_initial_fanout(
    url: &str,
    commit: &RealmCommit,
    peer: &arkret_wire::DidCoreId,
) -> Result<()> {
    use std::time::Duration;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let url = url.to_owned();
        let event = commit.event_ref.to_string();
        let peer = peer.to_string();
        let (count, delivered) = tokio::task::spawn_blocking(move || -> Result<(i64, bool)> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            let row = db.query_one(
                "SELECT count(*), coalesce(bool_and(state='delivered' AND last_http_status=200),false) FROM federation_outbox WHERE realm_fanout->'source_event_ids' ? $1 AND peer_id=$2",
                &[&event, &peer],
            )?;
            Ok((row.get(0), row.get(1)))
        })
        .await??;
        ensure!(
            count <= 1,
            "initial MLS publication enqueued duplicate fanout"
        );
        if count == 1 && delivered {
            println!(
                "[native-mls-replay-ready] exact_fanout_rows=1 delivered=1 http_status=200 no_snapshot_masking=1"
            );
            return Ok(());
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "initial MLS fanout did not complete before the replay baseline"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn read_material(
    governor: &crate::harness::ArkretServer,
    origin: &crate::harness::ArkretServer,
    event: &Event,
    info: &[u8],
    tree: &[u8],
    epoch: u64,
) -> Result<()> {
    let mut request = MlsGroupStateMaterialRequestBody {
        realm_id: event.realm_id.clone(),
        effective_scope: event.scope_ref.clone(),
        mls_group_id: event.scope_ref.canonical_mls_group_id()?,
        epoch,
        group_state_event_id: event.event_id.clone(),
        caller_actor_id: None,
        target_commit_event_ref: None,
        target_epoch: None,
        group_info_ref: serde_json::from_value(event.payload["group_info_ref"].clone())?,
        ratchet_tree_ref: serde_json::from_value(event.payload["ratchet_tree_ref"].clone())?,
        max_response_bytes: None,
    };
    let (status, raw) = governor
        .signed_peer_post(
            origin,
            "/_arkret/peer/mls/group-state-material",
            &arkret_canonical::canonical_json_bytes(&request)?,
            governor.service_id(),
        )
        .await?;
    ensure!(
        status == StatusCode::OK,
        "stored MLS read: {status} {}",
        String::from_utf8_lossy(&raw)
    );
    let response: MlsGroupStateMaterialResponseBody = serde_json::from_slice(&raw)?;
    let actual = response.validate_for_request(&request)?;
    ensure!(actual.group_info_bytes == info && actual.ratchet_tree_bytes == tree);
    request.group_info_ref = BlobRef::new(format!(
        "ak:blob:{}",
        arkret_canonical::sha256_digest(b"not the signed material ref")
    ))?;
    let (status, raw) = governor
        .signed_peer_post(
            origin,
            "/_arkret/peer/mls/group-state-material",
            &arkret_canonical::canonical_json_bytes(&request)?,
            governor.service_id(),
        )
        .await?;
    let problem: arkret_wire::Problem = serde_json::from_slice(&raw)?;
    ensure!(status == StatusCode::NOT_FOUND && problem.code() == "not_found");
    Ok(())
}

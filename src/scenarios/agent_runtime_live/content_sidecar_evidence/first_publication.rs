//! Real H/issuer, one accepted Agent root, a dropped HTTP response and a cold crypto process.
use std::path::Path;

use arkret_models_crypto::*;

use super::*;
use crate::harness::heap_future;

fn persist<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(&arkret_canonical::canonical_json_bytes(value)?)?;
    file.sync_all()?;
    Ok(())
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

async fn material(
    group: &arkret::ArkretMlsGroup,
    original: &Event,
    backup: &KeyBackup,
    store: &dyn garth::SecureKeyStore,
    operation: &str,
    plaintext: &[u8],
) -> Result<EventContentMaterial> {
    let [item] = backup.contents.as_slice() else {
        bail!("expected one root")
    };
    let context = item.root_context.clone().context("root context")?;
    let root = group.export_content_root(&context)?;
    let root_ref = arkret_crypto::content_history::content_root_ref(&root, &context)?;
    ensure!(item.root_ref.as_ref().map(|reference| reference.as_str()) == Some(root_ref.as_str()));
    let producer = group.local_content_endpoint()?;
    let vault = garth::mls::content_roots::ContentRootVault::new(
        store,
        &producer.actor_id,
        &producer.endpoint,
    );
    vault
        .retain_root(&ContentRootBackupEntry {
            item_kind: ContentRootItemKind::ContentEpochRoot,
            secret_key: item.secret_key.clone().context("chat root secret_key")?,
            root_context: context.clone(),
            root_base64url: root.clone(),
            root_ref: root_ref.clone(),
        })
        .await?;
    let intent = arkret_event_draft::EventIntent::from_authored(original);
    let salt = vault
        .reserve_salt(
            operation,
            "/payload/encrypted_content",
            &garth::mls::content_roots::ContentSaltBinding {
                intent: &intent,
                root_context: &context,
                root_ref: &root_ref,
                producer: &producer,
                content_type: "application/vnd.arkret.message+json",
                plaintext,
            },
        )
        .await?;
    let content_context = arkret_models_crypto::ContentKdfContext {
        root_ref: root_ref.clone(),
        purpose: ContentPurpose::EventBody,
        encryption_scheme: arkret::EncryptedPayloadScheme::EpochContentAead,
        encryption_algorithm: ContentEncryptionAlgorithm::Aes128Gcm,
        producer,
        content_key_salt: salt,
    }
    .resolve(context)?;
    let key = arkret_crypto::content_history::derive_content_key(&root, &content_context)?;
    Ok(EventContentMaterial {
        outer_event: EventContentMaterial::outer_event_for(original)?,
        key_commitment: arkret_crypto::content_history::content_key_commitment(
            &content_context,
            &key,
        )?,
        content_context,
    })
}

/// Separate OS processes share only the run-owned durable runtime directory.
pub fn agent_first_crypto_worker() -> Result<()> {
    let dir = std::path::PathBuf::from(
        std::env::var_os("COTEST_FIRST_AGENT_DIR").context("missing private runtime directory")?,
    );
    let mut group = arkret::ArkretMlsGroup::restore_from_state_record(&read(&dir.join("mls"))?)?;
    let backup: KeyBackup = read(&dir.join("root-packet"))?;
    let phase = std::env::var("COTEST_FIRST_AGENT_PHASE")?;
    match phase.as_str() {
        "reserve" | "freeze" => {
            let seed: [u8; 32] = read(&dir.join("signing-seed"))?;
            let store =
                garth::SdkKeyStoreSecureAdapter::new(arkret_keystore::EncryptedFileKeyStore::new(
                    dir.join("content.vault"),
                    "agent-first",
                    read(&dir.join("vault-master"))?,
                )?);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            for name in ["first", "denied"] {
                let mut event: Event = read(&dir.join(format!("{name}-intent")))?;
                let plain = arkret_canonical::canonical_json_bytes(&event.payload["content"])?;
                let m =
                    runtime.block_on(material(&group, &event, &backup, &store, name, &plain))?;
                let digest = arkret_canonical::sha256_digest(arkret_canonical::base64url_decode(
                    &m.content_context.content_key_salt,
                )?);
                let receipt = dir.join(format!("{name}-salt-digest"));
                if phase == "reserve" {
                    persist(&receipt, &digest)?;
                    continue;
                }
                ensure!(
                    read::<String>(&receipt)? == digest,
                    "reopened worker changed a reserved salt"
                );
                let reference = m.content_context.root_context.group_state_ref.clone();
                crate::harness::content::seal_message(
                    &mut group, &mut event, &reference, &plain, m,
                )?;
                crate::harness::refresh_typed_event_proof_with_signing_seed(&mut event, seed)?;
                persist(&dir.join(format!("{name}-signed")), &event)?;
            }
            if phase == "reserve" {
                std::process::exit(73);
            }
        }
        "reopen" => {
            let expected: Event = read(&dir.join("first-signed"))?;
            let held: arkret_wire::CommittedEventView = read(&dir.join("accepted"))?;
            ensure!(held.reducer_input() == Some(&expected));
            let envelope: arkret::EncryptedEnvelope =
                serde_json::from_value(expected.payload["encrypted_content"].clone())?;
            let context = backup.contents[0].root_context.clone().context("context")?;
            let root = group.export_content_root(&context)?;
            let m = EventContentMaterial::from_original(
                &expected,
                &envelope,
                context,
                group.original_content_endpoint(&expected)?,
            )?;
            ensure!(
                backup.contents[0]
                    .root_ref
                    .as_ref()
                    .is_some_and(|r| r.as_str() == m.content_context.root_ref.as_str())
            );
            let domain = arkret::mls_basic_credential_identity(expected.actual_signer())?;
            let header = envelope.reconstruct_pre_encryption_header(
                arkret::EncryptedPayloadScheme::EpochContentAead,
                expected.scope_ref.clone(),
                expected.kind.as_str(),
                std::str::from_utf8(&domain)?,
                None,
                m,
            )?;
            let restored =
                arkret_crypto::content_history::open_content(&root, &header, &envelope.ciphertext)?;
            persist(
                &dir.join("restored-digest"),
                &arkret_canonical::sha256_digest(restored),
            )?;
        }
        _ => bail!("unknown cold runtime phase"),
    }
    Ok(())
}

async fn worker(dir: &Path, phase: &str) -> Result<()> {
    let result = tokio::process::Command::new(std::env::current_exe()?)
        .args([
            "--ignored",
            "--exact",
            "agent_first_crypto_worker",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("COTEST_FIRST_AGENT_DIR", dir)
        .env("COTEST_FIRST_AGENT_PHASE", phase)
        .output()
        .await?;
    ensure!(
        if phase == "reserve" {
            result.status.code() == Some(73)
        } else {
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed")
        },
        "cold {phase} worker failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

pub(super) fn check_session(
    claims: &arkret_models_identity::SessionGrantMetadata,
    agent: &AgentRuntimeSession,
    source: &RealmId,
    writable: bool,
) -> Result<()> {
    let scope = claims
        .scope_details
        .as_ref()
        .context("Agent content ceiling")?;
    let project = std::slice::from_ref(source);
    ensure!(
        claims.account_id == agent.agent_account
            && scope.controller_principal_id == agent.controller_account.principal_id
            && scope.agent_key_authorization_ref == agent.key_authorization
            && scope.realm_ids.as_slice() == project
            && scope.resources.realm_ids.as_slice() == project
            && scope.strand_ids.is_empty()
            && scope.resources.strand_ids.is_empty()
            && scope.constraints.allowed_strand_ids.is_none()
            && scope.capability_grant_refs.is_empty(),
        "private session lacks the exact owner, key or source project binding"
    );
    let includes = |action: &str| claims.scopes.iter().any(|scope| scope == action);
    ensure!(
        !includes("ak.message.create")
            && includes(arkret_wire::CapabilityActionId::SIDECAR_WRITE) == writable,
        "private write ceiling does not match current Sidecar admission"
    );
    for required in [
        "ak.event.read",
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
        ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
        ServiceOperationId::SELF_KEYS_BACKUP_RESOURCE_REPLACE_V1,
    ] {
        ensure!(includes(required), "Agent session lacks {required}");
    }
    Ok(())
}

fn require_root_denial<T>(
    response: Result<T, arkret_http_client::Error>,
    phase: &str,
) -> Result<()> {
    match response {
        Err(arkret_http_client::Error::Api { status, error, .. }) => {
            ensure!(
                status == 403
                    && error.error_code() == Some(arkret_wire::ErrorCode::CapabilityDenied)
                    && error.diagnostic_code() == "capability_denied",
                "{phase}: unexpected root refusal {status} {}",
                error.diagnostic_code()
            );
            Ok(())
        }
        Err(_) => bail!("{phase}: missing authenticated root refusal"),
        Ok(_) => bail!("{phase}: read-only session received private root inputs"),
    }
}

struct PendingFirstWriter<'a> {
    context_path: &'a Path,
    deployment: &'a crate::harness::deployment::ActualAgentDeployment,
    enrollment: &'a Event,
    actions: &'a [&'a str],
}

#[async_trait::async_trait(?Send)]
impl JoinObserver for PendingFirstWriter<'_> {
    async fn before_consume(
        &self,
        controller: &Member,
        agent: &AgentRuntimeSession,
        _controller_group: &mut arkret::ArkretMlsGroup,
        agent_group: &mut arkret::ArkretMlsGroup,
        accepted: &arkret_wire::CommittedEventFullView,
        durable_state_path: &Path,
    ) -> Result<()> {
        let sidecar = accepted.event.require_realm_id()?;
        let source = self.enrollment.require_realm_id()?;
        let view = controller.client.sdk().sidecar_get(&sidecar).await?;
        ensure!(
            sidecar != source
                && view.sidecar.id == sidecar
                && view.sidecar.source_realm_id == source
                && view.sidecar.controller_account_id == controller.account,
            "private Add does not match the owner and source project"
        );
        let [permission] = view
            .current_permissions
            .as_deref()
            .context("missing owner permissions")?
        else {
            bail!("expected one selected Agent before consume")
        };
        ensure!(
            permission.agent_account_id == agent.agent_account
                && permission.agent_join_event_id == self.enrollment.event_id
                && permission.permission_commit_id.is_some()
                && permission.reply_allowed,
            "missing current private reply permission for the enrolled Agent"
        );
        // Sidecar §6.1 permits the owner to send once Welcome is durably queued.
        // The recipient still has no business write authority before consume.
        ensure!(
            durable_state_path.is_file(),
            "Welcome not persisted before consume"
        );
        let [recipient] = view.effective_endpoints.as_slice() else {
            bail!("expected exactly one queued recipient for the owner")
        };
        ensure!(
            recipient.agent_account_id == agent.agent_account
                && recipient.admission_generation == permission.admission_generation
                && recipient.authorization_event_ref == agent.key_authorization
                && recipient.endpoint
                    == (arkret_wire::EndpointId::AgentRuntime {
                        verification_method: agent.verification_method.clone(),
                    })
                && recipient.history_floor == accepted.commit.stream_position,
            "owner send target does not match the accepted Add and current Agent key"
        );
        // The joining endpoint can read the signed creation during the
        // handshake. Retain only the verified public coordinates here. After
        // consume its history floor may hide position zero again.
        let context = heap_future(|| {
            crate::harness::content::root_context(
                &agent.runtime,
                agent_group,
                &accepted.event.event_id,
            )
        })
        .await
        .context("verify Sidecar creation and roster before consume")?;
        persist(self.context_path, &context)?;
        // Request exactly the later writer's actions while the same Add still
        // lacks its consume. Service operations alone cannot expose a root.
        let (pending, claims) = heap_future(|| {
            content_direct_evidence::issue(self.deployment, agent, self.actions, &source)
        })
        .await?;
        check_session(&claims, agent, &source, false)?;
        let own = pending
            .sdk()
            .own_station_result_client()?
            .context("pending Agent issuer")?;
        let query = SidecarBackupPrepareQuery { realm_id: sidecar };
        require_root_denial(
            heap_future(|| own.prepare_sidecar_backup(&query)).await,
            "before Welcome consume",
        )?;
        Ok(())
    }
}

pub(super) async fn join_and_publish(
    deployment: crate::harness::deployment::ActualAgentDeployment,
    controller: Member,
    mut agent: AgentRuntimeSession,
    mut group: arkret::ArkretMlsGroup,
    (genesis, enrollment): (Event, Event),
    strand: arkret_wire::StrandId,
    actions: Vec<&str>,
) -> Result<()> {
    let ScopeRef::Realm {
        realm_id: sidecar_id,
    } = &genesis.scope_ref
    else {
        bail!("expected Sidecar genesis");
    };
    let own = agent
        .runtime
        .sdk()
        .own_station_result_client()?
        .context("issued Agent own-Station binding")?;
    let query = SidecarBackupPrepareQuery {
        realm_id: sidecar_id.clone(),
    };
    require_root_denial(
        heap_future(|| own.prepare_sidecar_backup(&query)).await,
        "before Add",
    )?;
    let journal = tempfile::tempdir()?;
    let context_path = journal.path().join("accepted-root-context");
    let pending = PendingFirstWriter {
        context_path: &context_path,
        deployment: &deployment,
        enrollment: &enrollment,
        actions: &actions,
    };
    let (state, receiver) = heap_future(|| {
        private_reply::join_agent_and_consume(
            &controller,
            &agent,
            &mut group,
            &genesis,
            Some(&pending),
            true,
            true,
        )
    })
    .await?;
    let source_realm = enrollment.require_realm_id()?;
    ensure!(state.event.scope_ref == genesis.scope_ref && sidecar_id != &source_realm);
    require_root_denial(
        heap_future(|| own.prepare_sidecar_backup(&query)).await,
        "after consume with original session",
    )?;
    let (write, claims) = heap_future(|| {
        content_direct_evidence::issue(&deployment, &agent, &actions, &source_realm)
    })
    .await?;
    check_session(&claims, &agent, &source_realm, true)?;
    agent.runtime = write;
    let basis: ContentRootContext = read(&context_path)?;
    heap_future(move || {
        run(
            deployment,
            controller,
            agent,
            receiver,
            state,
            (enrollment, strand, basis),
        )
    })
    .await
}

async fn reject_other_root_inputs(
    runtime: &TestActorClient,
    agent: &AgentRuntimeSession,
    prepared: &SidecarBackupSeriesContextResponseBody,
    entry: &ContentRootBackupEntry,
    producer: &ContentEndpoint,
    accepted_shape: &KeyBackup,
) -> Result<()> {
    let own = runtime
        .sdk()
        .own_station_result_client()?
        .context("Agent session")?;
    let seal = |inputs: &SidecarBackupSeriesContextResponseBody, root: &ContentRootBackupEntry| {
        garth::mls::content_roots::sidecar_publication::seal_sidecar_root(
            inputs,
            root,
            producer,
            &agent.controller_account,
            arkret_canonical::Timestamp::now(),
            |bytes| Ok(agent.runtime_key.sign(bytes).to_bytes().to_vec()),
        )
    };
    let mut future = prepared.clone();
    future.root_context.epoch += 1;
    let mut wrong_epoch = entry.clone();
    wrong_epoch.root_context = future.root_context.clone();
    wrong_epoch.root_ref = arkret_crypto::content_history::content_root_ref(
        &wrong_epoch.root_base64url,
        &wrong_epoch.root_context,
    )?;
    wrong_epoch.secret_key = format!(
        "root_{}",
        wrong_epoch.root_ref.as_str().trim_start_matches("sha256:")
    );
    let mnemonic = arkret::identity_root::format_bip39_identity_recovery_mnemonic(&[93; 32])?;
    let alternate =
        arkret::identity_root::derive_identity_recovery_key_material_from_bip39(&mnemonic, "", 0)?;
    let key = &alternate.backup_hpke_public_key_multikey;
    let mut wrong_recipient = prepared.clone();
    wrong_recipient.backup_hpke.public_key_multibase = key.clone();
    wrong_recipient.backup_hpke.key_agreement_ref =
        DidUrl::new(format!("did:key:{key}#{key}")).map_err(anyhow::Error::msg)?;
    ensure!(
        wrong_recipient.backup_hpke.key_agreement_ref != prepared.backup_hpke.key_agreement_ref
    );
    for (label, packet) in [
        ("epoch", seal(&future, &wrong_epoch)?),
        ("recipient", seal(&wrong_recipient, entry)?),
    ] {
        ensure!(
            matches!(
                heap_future(|| own.put_own_key_backup(&packet)).await,
                Err(arkret_http_client::Error::Api { status: 403, .. })
            ),
            "H did not refuse wrong {label}"
        );
    }
    let mut mixed =
        serde_json::to_value(accepted_shape.upload_for_path(&accepted_shape.backup_id)?)?;
    let items = mixed["contents"]
        .as_array_mut()
        .context("signed root index")?;
    items.push(serde_json::to_value(
        &seal(&future, &wrong_epoch)?.contents[0],
    )?);
    let response = runtime
        .put(&format!(
            "/_arkret/self/keys/backups/{}",
            accepted_shape.backup_id
        ))
        .header("idempotency-key", format!("mixed-{}", unique_uuid7()))
        .canonical_json(&mixed)?
        .send()
        .await?;
    let status = response.status();
    let error: arkret_wire::Problem = response.json().await?;
    ensure!(
        matches!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY | StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
        ) && matches!(
            error.error_code(),
            Some(
                arkret_wire::ErrorCode::SchemaViolation
                    | arkret_wire::ErrorCode::CapabilityDenied
                    | arkret_wire::ErrorCode::InvalidRequest
            )
        ),
        "unexpected mixed-root refusal: {status} {}",
        error.problem_type
    );
    println!(
        "[agent-first] H refused signed wrong epoch and wrong HPKE recipient, and rejected a mixed root index"
    );
    Ok(())
}

// Freeze the fixture's independent expectation at publication. The new
// device only gets a verification key from the owner's unlock response.
async fn publication_signer(
    station: &ArkretServer,
    controller: &Member,
    agent: &AgentRuntimeSession,
    packet: &KeyBackup,
) -> Result<arkret_models_applet::DepositSignerKey> {
    let original = controller
        .client
        .sdk()
        .committed_event_get(&agent.key_authorization)
        .await?;
    let arkret_wire::CommittedEventView::Full(full) = &original else {
        bail!("missing accepted Agent key authorization at publication")
    };
    super::super::pcr_originals::verify_control(full, agent, &controller.key.verifying_key())?;
    crate::scenarios::human_device_producer_live::ensure_commit_signed_by(&full.commit, station)?;
    let payload = AgentKeyAuthorizePayload::try_from(&full.event)?;
    ensure!(
        full.event.event_id == agent.key_authorization
            && payload.agent_id == agent.agent_account.principal_id
            && payload.accountable_principal_id == controller.account.principal_id
            && payload.public_key.verification_method == agent.verification_method
            && payload.public_key.key.as_str()
                == arkret_canonical::base64url_encode(agent.runtime_key.verifying_key().as_bytes())
            && packet
                .signature_proof
                .agent_authorization_event_ref
                .as_ref()
                == Some(&full.event.event_id)
            && packet.signature_proof.verification_method == payload.public_key.verification_method,
        "deposit signer differs from the original Agent authorization"
    );
    Ok(arkret_models_applet::DepositSignerKey {
        backup_id: packet.backup_id.clone(),
        agent_account_id: agent.agent_account.clone(),
        agent_authorization_event_ref: full.event.event_id.clone(),
        agent_authorization_commit_id: full.commit.commit_id.clone(),
        verification_method: payload.public_key.verification_method,
        public_key_base64url: payload.public_key.key,
    })
}

async fn run(
    mut deployment: crate::harness::deployment::ActualAgentDeployment,
    controller: Member,
    agent: AgentRuntimeSession,
    receiver: arkret::ArkretMlsGroup,
    state: arkret_wire::CommittedEventFullView,
    (enrollment, strand, basis): (Event, arkret_wire::StrandId, ContentRootContext),
) -> Result<()> {
    let scope = state.event.scope_ref.clone();
    let ScopeRef::Realm { realm_id: sidecar } = &scope else {
        bail!("expected Sidecar");
    };
    let runtime = &agent.runtime;
    let own = runtime
        .sdk()
        .own_station_result_client()?
        .context("issued Agent host binding")?;
    let query = SidecarBackupPrepareQuery {
        realm_id: sidecar.clone(),
    };
    receiver.verify_installed_historical_base(&state, &state.event.event_id)?;
    basis.validate()?;
    ensure!(
        basis.group_state_ref == state.event.event_id
            && basis.effective_scope == scope
            && basis.epoch == receiver.epoch()
            && basis.cipher_suite == receiver.group_ciphersuite_canonical_id()?
            && basis.backup_strategy_ref == sidecar.event_id(),
        "retained handshake context differs from the installed private group"
    );
    let prepared = heap_future(|| own.prepare_sidecar_backup(&query))
        .await
        .context("effective Agent first root preparation")?;
    let prepared = prepared.value()?;
    let series = prepared.series_id.clone();
    ensure!(
        prepared.series_sequence == 0
            && prepared.root_context == basis
            && prepared.supersedes_id.is_none()
    );
    let producer = receiver.local_content_endpoint()?;
    let root = receiver.export_content_root(&basis)?;
    let root_ref = arkret_crypto::content_history::content_root_ref(&root, &basis)?;
    let entry = ContentRootBackupEntry {
        item_kind: ContentRootItemKind::ContentEpochRoot,
        secret_key: format!("root_{}", root_ref.as_str().trim_start_matches("sha256:")),
        root_ref,
        root_context: basis,
        root_base64url: root,
    };
    let packet = garth::mls::content_roots::sidecar_publication::seal_sidecar_root(
        prepared,
        &entry,
        &producer,
        &agent.controller_account,
        arkret_canonical::Timestamp::now(),
        |b| Ok(agent.runtime_key.sign(b).to_bytes().to_vec()),
    )?;
    heap_future(|| reject_other_root_inputs(runtime, &agent, prepared, &entry, &producer, &packet))
        .await?;
    ensure!(packet.actor_id == ActorId::account(controller.account.clone()));
    packet.validate_deposit_author(&agent.agent_account)?;
    let signer =
        heap_future(|| publication_signer(&deployment.station, &controller, &agent, &packet))
            .await?;
    let dir = tempfile::tempdir()?;
    let dirpath = dir.path();
    persist(&dirpath.join("root-packet"), &packet)?;
    persist(&dirpath.join("mls"), &receiver.export_state_record()?)?;
    let mut master = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *master)
        .map_err(|e| anyhow::anyhow!("runtime test keystore entropy: {e}"))?;
    persist(&dirpath.join("vault-master"), &*master)?;
    persist(&dirpath.join("signing-seed"), &agent.runtime_key.to_bytes())?;
    // Match KeyBackupClient's complete PUT unit. Only the protected path
    // carries the backup ID, and this deposit never activates a new series.
    let upload = packet.upload_for_path(&packet.backup_id)?;
    let digest = arkret_canonical::canonical_sha256(&(&packet, None::<Event>))?;
    let idempotency = format!("arkret-key-backup-{}", digest.trim_start_matches("sha256:"));
    crate::harness::withhold_station_receipt(
        runtime
            .put(&format!("/_arkret/self/keys/backups/{}", packet.backup_id))
            .header("idempotency-key", idempotency)
            .canonical_json(&upload)?,
    )
    .await?;
    let frozen_packet: KeyBackup = read(&dirpath.join("root-packet"))?;
    let contender = garth::mls::content_roots::sidecar_publication::seal_sidecar_root(
        prepared,
        &entry,
        &producer,
        &agent.controller_account,
        arkret_canonical::Timestamp::now(),
        |bytes| Ok(agent.runtime_key.sign(bytes).to_bytes().to_vec()),
    )?;
    ensure!(contender.backup_id != frozen_packet.backup_id && contender.series_sequence == 0);
    let (left, right, conflict) = tokio::join!(
        heap_future(|| own.put_own_key_backup(&frozen_packet)),
        heap_future(|| own.put_own_key_backup(&frozen_packet)),
        heap_future(|| own.put_own_key_backup(&contender)),
    );
    ensure!(
        matches!(conflict, Err(arkret_http_client::Error::Api { status: 409, error, .. })
        if error.extensions.get("reason_code").and_then(|v| v.as_str()) == Some(arkret_wire::ReasonCode::SERIES_SEQ_NOT_MONOTONIC)),
        "a different first packet must lose the series race"
    );
    for ack in [left?, right?] {
        ensure!(
            ack.value()?.backup_id == packet.backup_id
                && ack.value()?.ciphertext_digest == packet.ciphertext_digest
        );
    }
    let after = heap_future(|| own.prepare_sidecar_backup(&query)).await?;
    ensure!(
        after.value()?.series_sequence == 1
            && after.value()?.supersedes_id.as_ref() == Some(&packet.backup_id)
            && after
                .value()?
                .current_epoch_covered_backup
                .as_ref()
                .is_some_and(|covered| covered.backup_id == packet.backup_id
                    && covered.root_ref == entry.root_ref)
    );
    println!(
        "[agent-first] vacant series, one root PUT, lost HTTP receipt, concurrent exact retries; next sequence 1"
    );
    let text = arkret::ContentBlock::text("First private message of this epoch");
    let plaintext = arkret_canonical::canonical_json_bytes(&text)?;
    for (name, body) in [
        ("first", text),
        (
            "denied",
            arkret::ContentBlock::text("must remain uncommitted"),
        ),
    ] {
        let e = agent.author_scoped_event(
            arkret_wire::EventKind::MessageCreate,
            scope.clone(),
            json!({"strand_id":strand,"track_name":"discussion","content":body}),
            vec![],
        )?;
        persist(&dirpath.join(format!("{name}-intent")), &e)?;
    }
    drop(receiver);
    worker(dirpath, "reserve").await?;
    worker(dirpath, "freeze").await?;
    let first: Event = read(&dirpath.join("first-signed"))?;
    let submit = |e: &Event| {
        runtime
            .post("/_arkret/self/events")
            .canonical_json(&arkret_wire::EventAdmissionSubmission::new(e.clone()))
    };
    crate::harness::withhold_station_receipt(submit(&first)?).await?;
    heap_future(|| deployment.station.restart_external_process()).await?;
    let controller_sdk = controller.client.sdk();
    let recovered = heap_future(|| controller_sdk.committed_event_get(&first.event_id)).await?;
    ensure!(recovered.reducer_input() == Some(&first));
    let suite = first
        .require_realm_id()
        .expect("Realm event")
        .digest_suite_code()
        .digest_suite();
    first.verify_event_id_matches_content_with_digest_suite(suite)?;
    let proof = first
        .producer_proof
        .as_ref()
        .context("missing original Agent proof")?;
    ensure!(
        proof.verification_method == agent.verification_method
            && first.actual_signer() == &producer.actor_id
    );
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &arkret_signatures::EventProofBuilder::new().envelope_bytes(&first)?,
        &producer.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: arkret_canonical::base64url_decode(signer.public_key_base64url.as_str())?,
        },
        suite,
    )?;
    crate::scenarios::human_device_producer_live::ensure_commit_signed_by(
        recovered.commit(),
        &deployment.station,
    )?;
    persist(&dirpath.join("accepted"), &recovered)?;
    worker(dirpath, "reopen").await?;
    ensure!(
        read::<String>(&dirpath.join("restored-digest"))?
            == arkret_canonical::sha256_digest(&plaintext)
    );
    let retry: Event = read(&dirpath.join("first-signed"))?;
    let receipt: AuthoritySubmitResponseBody =
        serde_json::from_value(expect_json(submit(&retry)?, StatusCode::OK).await?)?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = receipt else {
        bail!("first-message replay was not accepted")
    };
    ensure!(
        &commit == recovered.commit(),
        "replay produced a different Commit"
    );
    let leave = controller
        .client
        .author_event(
            enrollment.require_realm_id()?.as_str(),
            "ak.member.state",
            json!({
                "realm_id":enrollment.require_realm_id()?,
                "member_actor_id":ActorId::account(agent.agent_account.clone()),"membership":"leave"
            }),
        )
        .await?;
    let left = crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &controller.client,
        &controller.account,
        controller.device.as_str(),
        &leave,
    )
    .await?;
    crate::scenarios::human_device_producer_live::ensure_commit_signed_by(
        &left,
        &deployment.station,
    )?;
    ensure!(matches!(
        own.prepare_sidecar_backup(&query).await,
        Err(arkret_http_client::Error::Api { status: 403, .. })
    ));
    ensure!(
        matches!(
            own.put_own_key_backup(&frozen_packet).await,
            Err(arkret_http_client::Error::Api { status: 403, .. })
        ),
        "revoked runtime recovered a backup receipt through replay"
    );
    let denied: Event = read(&dirpath.join("denied-signed"))?;
    let response = submit(&denied)?.send().await?;
    let status = response.status();
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        status == StatusCode::FORBIDDEN
            || (status == StatusCode::CONFLICT
                && problem
                    .extensions
                    .get("reason_code")
                    .and_then(serde_json::Value::as_str)
                    == Some(arkret_wire::ReasonCode::EPOCH_UPDATE_REQUIRED)),
        "unexpected post-revocation refusal: {status} {}",
        problem.problem_type
    );
    crate::harness::expect_api_error(
        controller.client.get(&format!(
            "/_arkret/self/committed-events/{}",
            denied.event_id
        )),
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    let database = deployment
        .station
        .owned_database_url()
        .context("H database")?
        .to_owned();
    let stream = serde_json::to_value(arkret_wire::StreamRef::from_scope(&scope, None)?)?;
    let subject = ActorId::account(agent.controller_account.clone()).to_string();
    let recovery_database = database.clone();
    let counts = tokio::task::spawn_blocking(move || -> Result<(i64, i64)> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let row = db.query_one(
            "SELECT (SELECT count(*) FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                       WHERE c.stream_ref=$1 AND e.kind='ak.message.create'),
                    (SELECT count(*) FROM key_backup_identities WHERE actor_id=$2 AND series_id=$3)",
            &[&stream, &subject, &series.as_str()],
        )?;
        Ok((row.get(0), row.get(1)))
    })
    .await??;
    ensure!(
        counts == (1, 1),
        "expected one accepted message and one backup: {counts:?}"
    );
    println!(
        "[agent-first] after cold H and client restart original body recovered; replay returned original {}; revoked send {status}; messages={}, backups={}",
        commit.commit_id, counts.0, counts.1
    );
    let mnemonic = deployment.controller_recovery_words;
    let fixture = crate::scenarios::_helpers::canonical_api::CanonicalApiFixture::from_owned(
        deployment.station,
        deployment.controller,
        deployment.http,
        deployment.endpoints,
        deployment.oidc_client_id,
    );
    let sibling = heap_future(|| fixture.pair_sibling()).await?;
    ensure!(sibling.device_id != controller.client.device_id);
    for read in [DepositRead::ById, DepositRead::ByOriginal] {
        let opened = heap_future(|| {
            recover_on_new_device(
                &sibling,
                &recovered,
                &mnemonic,
                producer.clone(),
                None,
                BackupOrigin::AgentDeposit {
                    packet: &frozen_packet,
                    signer: &signer,
                    read,
                },
            )
        })
        .await?;
        ensure!(
            opened.as_slice() == std::slice::from_ref(&plaintext),
            "authorized new device could not recover first Agent message"
        );
    }
    let backup_id = frozen_packet.backup_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&recovery_database, postgres::NoTls)?;
        let row = db.query_one(
            "SELECT count(*), count(*) FILTER (WHERE a.challenge ? 'content_history'),
                    count(*) FILTER (WHERE a.remaining_bytes=0 AND e.charge>0
                       AND e.consumed_at IS NOT NULL AND e.request_digest IS NOT NULL AND e.holder IS NOT NULL)
             FROM key_backup_unlock_authorities a JOIN key_backup_unlock_entries e USING(authority_id)
             WHERE e.backup_id=$1 AND a.kind='current_device'",
            &[&backup_id],
        )?;
        ensure!(
            (row.get::<_, i64>(0), row.get::<_, i64>(1), row.get::<_, i64>(2)) == (2, 1, 2),
            "expected exactly one consumed challenge per authorized pickup path"
        );
        Ok(())
    })
    .await??;
    println!(
        "[agent-first] authorized new device verified the original Agent deposit and frozen signing authority, then recovered the exact original plaintext"
    );
    Ok(())
}

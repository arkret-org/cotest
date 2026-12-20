// TypeScript client for `cotest-provision`, the Rust provisioning bridge.
//
// The canonical registration chain — Coauth account, OAuth authorization, gate
// handoff, PCR founding — exists once, in Rust
// (`cotest/crates/test-support/src/provisioning/`). This module is how the
// Playwright suite calls it, so the two sides cannot drift on what founding a
// principal means.
//
// **Placement**: 1725's P2 asks for this to live in a private
// `e2e/packages/test-support` package. It is here for now because the API is a
// handful of calls and a lifecycle; move it once the surface is settled enough
// that a package boundary buys something. What must not change in the move is
// the ownership below.
//
// **One bridge per worker, not per call.** The bridge holds the cookie jar
// carrying Coauth's authenticated account session, and the gate handoff
// authorizes against it. Restarting it between steps loses the session. It also
// holds the founding device key and the handoff grant, which deliberately never
// cross this boundary: a caller that could read the grant could present it.

import { spawn, type ChildProcessByStdio } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import { createInterface, type Interface } from "node:readline";

import { requiredEnv } from "./env";
import type { NativeContentCustody } from "./native-content-custody";

/// How long a single bridge call may take before the caller is told it failed.
///
/// The chain's slowest leg is the mock-email poll, which the Rust side bounds
/// at 30s. Anything past a minute is a hang, not a slow deployment.
const CALL_TIMEOUT_MS = 60_000;

type BridgeResponse =
  | { id: string; ok: true; result: Record<string, unknown> }
  | { id: string; ok: false; error: string };

export type DeploymentEndpoints = {
  coauthBaseUrl: string;
  colandBaseUrl: string;
  mockEmailBaseUrl?: string;
};

export type StationFacts = {
  trustDomain: string;
  serviceId: string;
};

/// The closed `AccountId`: a principal is only addressable together with the
/// Station that holds it.
export type AccountId = {
  principal_id: string;
  station_id: string;
};

/// The initial DPoP-bound session grant, as the register step issued it.
export type SessionGrant = {
  sessionGrant: string;
  sessionGrantId: string;
  audienceId: string;
  deviceId?: string;
  grantedScope: string[];
  expiresAt: string;
};

/**
 * A principal the canonical chain founded.
 *
 * Named fields rather than the raw register response: the Rust side parses that
 * into the SDK's own `AccountRegisterResponseBody`, and re-deriving the same paths
 * here would be a second reader of the same shape, free to drift from it.
 *
 * What is deliberately absent is key material. The founding device key, the
 * handoff grant and the Event signer's seed all stay in the bridge process;
 * `eventVerificationMethod` is the public name of the last one, and acting *as*
 * this principal means asking the bridge to, not holding its keys.
 */
export type FoundedPrincipal = {
  principalId: string;
  did: string;
  deviceId: string;
  accountId: AccountId;
  eventVerificationMethod: string;
  recoveryKey: string;
  grant: SessionGrant;
  bindingReceipt: Record<string, unknown>;
  pcrGenesisCommits: Array<Record<string, unknown>>;
};

function endpointsWire(endpoints: DeploymentEndpoints) {
  return {
    coauth_base_url: endpoints.coauthBaseUrl,
    coland_base_url: endpoints.colandBaseUrl,
    mock_email_base_url: endpoints.mockEmailBaseUrl ?? null,
  };
}

// stderr is inherited so the bridge's diagnostics land in the run log rather
// than in a buffer nobody reads; that is why the third stream is `null` here.
type BridgeProcess = ChildProcessByStdio<Writable, Readable, null>;

/**
 * A running bridge process, owned by whoever created it.
 *
 * Create one per Playwright worker and `dispose()` it in worker teardown. The
 * class deliberately has no global instance: two callers sharing one bridge
 * would share one Coauth account session, and the second caller's handoff would
 * authorize as the first caller's account.
 */
export class ProvisioningBridge {
  #child: BridgeProcess;
  #lines: Interface;
  #pending = new Map<
    string,
    { resolve: (value: Record<string, unknown>) => void; reject: (error: Error) => void }
  >();
  #nextId = 1;
  #exited?: Error;

  private constructor(child: BridgeProcess) {
    this.#child = child;
    this.#lines = createInterface({ input: child.stdout });
    this.#lines.on("line", (line) => this.#onLine(line));
    // A bridge that dies takes every in-flight call with it. Without this the
    // callers would sit until their own timeout and report the wrong thing.
    child.on("exit", (code, signal) => {
      this.#exited = new Error(
        `cotest-provision exited (code=${code ?? "null"}, signal=${signal ?? "null"})`,
      );
      for (const [, waiter] of this.#pending) waiter.reject(this.#exited);
      this.#pending.clear();
    });
  }

  static start(sessionId?: string): ProvisioningBridge {
    // The runner builds the binary and exports its path; `cargo run` here would
    // contend on the build-directory lock while holding a session open.
    const binary = requiredEnv("COTEST_PROVISION_BIN");
    const child = spawn(binary, [], {
      stdio: ["pipe", "pipe", "inherit"],
      env: { ...process.env, SSL_CERT_FILE: requiredEnv("COTEST_RUN_SCOPED_CA_PEM"),
        ...(sessionId ? { COTEST_PROVISION_SESSION_ID: sessionId } : {}) },
    });
    return new ProvisioningBridge(child);
  }

  /** Seal one full Event using imported real registration custody and native Root publication. */
  async sealNativeMessage(args: {
    custody: NativeContentCustody;
    sourceCredential: string;
    groupState: string;
    groupStateRef: string;
    event: Record<string, unknown>;
  }): Promise<{ event: Record<string, unknown>; groupState: string }> {
    const result = await this.#call("native_seal_message", {
      principal: args.custody.principal,
      station_base_url: args.custody.stationBaseUrl,
      coauth_base_url: args.custody.coauthBaseUrl,
      trust_domain: args.custody.trustDomain,
      session_signing_seed_b64url: args.custody.sessionSigningSeedB64url,
      source_credential: args.sourceCredential,
      group_state: args.groupState,
      group_state_ref: args.groupStateRef,
      event: args.event,
    });
    if (typeof result.group_state !== "string" || !result.event
      || typeof result.event !== "object" || Array.isArray(result.event)) {
      throw new Error("Native content bridge returned no complete sealed Event and group state");
    }
    return { event: result.event as Record<string, unknown>, groupState: result.group_state };
  }

  /** Opaque run-owned address only; neither private keys nor a caller-selected path. */
  async pairAgentRuntime(args: {
    endpoints: DeploymentEndpoints;
    controllerAccountId: AccountId;
    controllerGrant: string;
    controllerIssuerId: string;
    controllerHolderSeed: string;
    controllerEventSeed: string;
    controllerVerificationMethod: string;
    agentId: string; strandId: string;
  }): Promise<{ runtimeId: string; authorizationEventId: string }> {
    const result = await this.#call("agent_runtime_pair", {
      station_base_url: args.endpoints.colandBaseUrl, coauth_base_url: args.endpoints.coauthBaseUrl,
      controller_account_id: args.controllerAccountId, controller_grant: args.controllerGrant,
      expected_issuer_id: args.controllerIssuerId,
      controller_holder_seed: args.controllerHolderSeed, controller_event_seed: args.controllerEventSeed,
      controller_verification_method: args.controllerVerificationMethod,
      agent_id: args.agentId, strand_id: args.strandId,
    });
    return { runtimeId: String(result.runtime_id), authorizationEventId: String(result.authorization_event_id) };
  }

  async issueAgentContentSession(runtimeId: string): Promise<void> {
    const result = await this.#call("agent_runtime_issue_current_session", { runtime_id: runtimeId });
    if (result.issued !== true) throw new Error("Agent fresh content session was not issued");
  }

  /** Freeze original Agent-signed bytes in Garth before a readonly effect cut. */
  async prepareAgentMessage(args: { runtimeId: string; realmId: string; strandId: string; text: string }): Promise<string> {
    const result = await this.#call("agent_runtime_prepare_message", {
      runtime_id: args.runtimeId, realm_id: args.realmId, strand_id: args.strandId, text: args.text,
    });
    return String(result.event_id);
  }

  async submitAgentMessage(runtimeId: string, eventId: string): Promise<{
    eventId: string; accepted: boolean; commitId?: string; registeredCode?: string; httpStatus?: number;
  }> {
    const result = await this.#call("agent_runtime_submit_message", { runtime_id: runtimeId, event_id: eventId });
    if (typeof result.accepted !== "boolean") throw new Error("Agent runtime omitted a definitive outcome");
    return { eventId: String(result.event_id), accepted: result.accepted,
      commitId: typeof result.commit_id === "string" ? result.commit_id : undefined,
      registeredCode: typeof result.registered_code === "string" ? result.registered_code : undefined,
      httpStatus: typeof result.http_status === "number" ? result.http_status : undefined };
  }

  /** Opaque run-owned address only; neither private keys nor a caller-selected path. */
  async custodySession(): Promise<{ sessionId: string; pid: number }> {
    const result = await this.#call("custody_session", {});
    return { sessionId: String(result.session_id), pid: Number(result.pid) };
  }

  /** Real process crash. Await reaping before the same custody may be reopened. */
  async kill(): Promise<void> {
    if (this.#child.exitCode !== null || this.#child.signalCode !== null) return;
    await new Promise<void>((resolve, reject) => {
      this.#child.once("exit", (_code, signal) => {
        this.#lines.close();
        signal === "SIGKILL" ? resolve() : reject(new Error(`expected SIGKILL, got ${signal}`));
      });
      if (!this.#child.kill("SIGKILL")) reject(new Error("could not kill provisioning process"));
    });
  }





  /** Rust dispatches only recognized SDK EventSpecs, then persists and submits through Garth. */
  async submitTypedEvent(args: { handoffId: string; realmId: string; kind: string; payload: Record<string, unknown>; semanticRefs?: Array<Record<string, unknown>> }): Promise<Record<string, unknown>> {
    return this.#call("garth_submit_typed_event", { handoff_id: args.handoffId, realm_id: args.realmId,
      kind: args.kind, payload: args.payload, semantic_refs: args.semanticRefs ?? [] });
  }



  async registrationCustody(handoffId: string): Promise<{ requestDigest: string; acceptedPersisted: boolean }> {
    const result = await this.#call("registration_custody", { handoff_id: handoffId });
    return { requestDigest: String(result.request_digest), acceptedPersisted: result.accepted_persisted === true };
  }

  async recoverPrincipal(handoffId: string): Promise<Record<string, unknown>> {
    return this.#call("recover_principal", { handoff_id: handoffId });
  }

  #onLine(line: string) {
    if (!line.trim()) return;
    let response: BridgeResponse;
    try {
      response = JSON.parse(line) as BridgeResponse;
    } catch (error) {
      // Unparseable output means the protocol is broken, not that one call
      // failed; fail everyone rather than leave them waiting.
      const failure = new Error(
        `cotest-provision emitted a non-JSON line: ${line} (${String(error)})`,
      );
      for (const [, waiter] of this.#pending) waiter.reject(failure);
      this.#pending.clear();
      return;
    }
    const waiter = this.#pending.get(response.id);
    if (!waiter) return;
    this.#pending.delete(response.id);
    if (response.ok) waiter.resolve(response.result);
    else waiter.reject(new Error(response.error));
  }

  async #call(op: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.#exited) throw this.#exited;
    const id = String(this.#nextId++);
    const request = JSON.stringify({ id, op, ...body });
    const settled = new Promise<Record<string, unknown>>((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
    });
    this.#child.stdin.write(`${request}\n`);

    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        this.#pending.delete(id);
        reject(new Error(`cotest-provision ${op} did not answer within ${CALL_TIMEOUT_MS}ms`));
      }, CALL_TIMEOUT_MS);
    });
    try {
      return await Promise.race([settled, timeout]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async describeStation(endpoints: DeploymentEndpoints): Promise<StationFacts> {
    const result = await this.#call("describe_station", endpointsWire(endpoints));
    return {
      trustDomain: String(result.trust_domain),
      serviceId: String(result.service_id),
    };
  }

  /** Browser authentication stays in the caller's cookie jar. */
  async registerBrowserAccount(
    coauthBaseUrl: string,
    account: { handle: string; password: string; email: string; displayName: string },
    verification: { inbox: string } | { code: string },
  ): Promise<void> {
    await this.#call("register_browser_account", {
      coauth_base_url: coauthBaseUrl,
      mock_email_base_url: "inbox" in verification ? verification.inbox : null,
      verification_code: "code" in verification ? verification.code : null,
      account: { handle: account.handle, password: account.password, email: account.email, display_name: account.displayName },
    });
  }

  /** Register an account through Coauth's product API and authenticate it. */
  async provisionUnboundAccount(
    endpoints: DeploymentEndpoints,
    account: { handle: string; password: string; email?: string; displayName?: string },
  ): Promise<void> {
    await this.#call("provision_unbound_account", {
      endpoints: endpointsWire(endpoints),
      account: {
        handle: account.handle,
        password: account.password,
        email: account.email ?? null,
        display_name: account.displayName ?? null,
      },
    });
  }

  /**
   * Exchange an authorization for a handoff.
   *
   * Returns only the handoff id: the grant and the founding device key stay in
   * the bridge process, and `foundPrincipal` refers back to them by that id.
   */
  async createAccountHandoff(args: {
    coauthBaseUrl: string;
    clientId: string;
    audienceId: string;
    deviceLabel: string;
  }): Promise<{ handoffId: string; binding: Record<string, unknown> }> {
    const result = await this.#call("create_account_handoff", {
      coauth_base_url: args.coauthBaseUrl,
      client_id: args.clientId,
      audience_id: args.audienceId,
      device_label: args.deviceLabel,
    });
    return {
      handoffId: String(result.handoff_id),
      binding: (result.binding ?? {}) as Record<string, unknown>,
    };
  }

  async foundPrincipal(args: {
    handoffId: string;
    endpoints: DeploymentEndpoints;
    trustDomain: string;
    audienceId: string;
    deviceId: string;
    displayName: string;
  }): Promise<FoundedPrincipal> {
    const result = await this.#call("found_principal", {
      handoff_id: args.handoffId,
      coauth_base_url: args.endpoints.coauthBaseUrl,
      coland_base_url: args.endpoints.colandBaseUrl,
      trust_domain: args.trustDomain,
      audience_id: args.audienceId,
      device_id: args.deviceId,
      display_name: args.displayName,
    });
    const grant = result.session_grant as Record<string, unknown>;
    return {
      principalId: String(result.principal_id),
      did: String(result.did),
      deviceId: String(result.device_id),
      accountId: result.account_id as AccountId,
      eventVerificationMethod: String(result.event_verification_method),
      recoveryKey: String(result.recovery_key),
      grant: {
        sessionGrant: String(grant.session_grant),
        sessionGrantId: String(grant.session_grant_id),
        audienceId: String(grant.audience_id),
        deviceId: grant.device_id === null ? undefined : String(grant.device_id),
        grantedScope: (grant.granted_scope ?? []) as string[],
        expiresAt: String(grant.expires_at),
      },
      bindingReceipt: (result.binding_receipt ?? {}) as Record<string, unknown>,
      pcrGenesisCommits: (result.pcr_genesis_commits ?? []) as Array<
        Record<string, unknown>
      >,
    };
  }

  /** Service accepted, host outcome not persisted. Caller must kill before recovery. */
  async acceptBeforePersist(args: {
    handoffId: string; endpoints: DeploymentEndpoints; trustDomain: string;
    audienceId: string; deviceId: string; displayName: string;
  }): Promise<{ outcome: Record<string, unknown>; pid: number }> {
    const result = await this.#call("found_principal", {
      handoff_id: args.handoffId, coauth_base_url: args.endpoints.coauthBaseUrl,
      coland_base_url: args.endpoints.colandBaseUrl, trust_domain: args.trustDomain,
      audience_id: args.audienceId, device_id: args.deviceId, display_name: args.displayName,
      stop_after_accept: true,
    });
    if (result.accepted_before_persist !== true) throw new Error("host persistence cut was not reached");
    return { outcome: result.outcome as Record<string, unknown>, pid: Number(result.pid) };
  }

  /**
   * Read a founded principal's own account, as the Station sees it.
   *
   * Referred to by handoff id because both halves of the authorization stay in
   * the bridge: the grant and the device key whose proof the Station checks
   * against it. The endpoint and its operation id are chosen on the Rust side —
   * a caller that passed its own URL would be carrying protocol knowledge on
   * this side of the boundary, which is the thing one implementation of the
   * chain is meant to prevent.
   *
   * Returns the status rather than throwing on a rejection, so a test can
   * assert that the Station refuses what it should refuse.
   */
  async readSelfAccountViewer(args: {
    handoffId: string;
    colandBaseUrl: string;
  }): Promise<{ status: number; body: Record<string, unknown> }> {
    const result = await this.#call("read_self_account_viewer", {
      handoff_id: args.handoffId,
      coland_base_url: args.colandBaseUrl,
    });
    return {
      status: Number(result.status),
      body: (result.body ?? {}) as Record<string, unknown>,
    };
  }

  /**
   * Build a Garth client for a founded principal.
   *
   * From here the bridge holds an `ArkretClient` over `NativeExecutor` and a
   * durable `FileStore` for this principal. The grant and device key stay on
   * that side; this call only says "make one", and later calls name it by the
   * same handoff id.
   */
  async openGarthClient(args: {
    handoffId: string;
    colandBaseUrl: string;
    accountId: { principal_id: string; station_id: string };
    deviceId: string;
  }): Promise<{ storeRoot: string; identitySnapshotPath: string; identityRestoredFromDisk: boolean }> {
    const result = await this.#call("garth_client_open", {
      handoff_id: args.handoffId,
      coland_base_url: args.colandBaseUrl,
      account_id: args.accountId,
      device_id: args.deviceId,
    });
    if (result.identity_restored_from_disk !== true) throw new Error("Garth identity was not restored from durable accepted material");
    return { storeRoot: String(result.store_root), identitySnapshotPath: String(result.identity_snapshot_path), identityRestoredFromDisk: true };
  }

  async garthCursor(handoffId: string): Promise<string | undefined> {
    const result = await this.#call("garth_cursor", { handoff_id: handoffId });
    return typeof result.cursor === "string" ? result.cursor : undefined;
  }

  /** Run one bounded account-subscribe round through Garth's engine. */
  async garthSyncAccount(args: {
    handoffId: string;
    realmId?: string;
  }): Promise<{ rounds: number; cursor: string | null; stopReason: string; eventIds: string[] }> {
    const result = await this.#call("garth_sync_account", {
      handoff_id: args.handoffId,
      ...(args.realmId ? { realm_id: args.realmId } : {}),
    });
    return {
      rounds: Number(result.rounds),
      cursor: (result.cursor ?? null) as string | null,
      stopReason: String(result.stop_reason),
      eventIds: Array.isArray(result.event_ids) ? result.event_ids.map(String) : [],
    };
  }

  /** Destroy and rebuild the entire runtime, then resume its real subscription from the durable cursor. */
  async garthCursorAfterRestart(args: {
    handoffId: string;
    realmId?: string;
  }): Promise<{ cursor: string | null; identityRestoredFromDisk: boolean }> {
    const result = await this.#call("garth_cursor_after_restart", {
      handoff_id: args.handoffId,
      ...(args.realmId ? { realm_id: args.realmId } : {}),
    });
    return { cursor: (result.cursor ?? null) as string | null, identityRestoredFromDisk: result.identity_restored_from_disk === true };
  }

  /** Submit a registered Realm bootstrap and explicit discussion through Garth's durable queue. */
  async garthCreateRealm(args: { handoffId: string; title: string }): Promise<{
    realmId: string; strandId: string; genesisEventId: string;
  }> {
    const result = await this.#call("garth_create_realm", { handoff_id: args.handoffId, title: args.title });
    return { realmId: String(result.realm_id), strandId: String(result.strand_id), genesisEventId: String(result.genesis_event_id) };
  }

  async garthJoinRealm(args: { handoffId: string; realmId: string }): Promise<void> {
    await this.#call("garth_join_realm", { handoff_id: args.handoffId, realm_id: args.realmId });
  }

  async garthGrantMessages(args: {
    handoffId: string; realmId: string; genesisEventId: string; subjectAccountId: AccountId;
  }): Promise<void> {
    await this.#call("garth_grant_messages", { handoff_id: args.handoffId, realm_id: args.realmId,
      genesis_event_id: args.genesisEventId, subject_account_id: args.subjectAccountId });
  }

  async garthSendMessage(args: {
    handoffId: string; realmId: string; strandId: string; body: string;
  }): Promise<{ eventId: string; commitId: string }> {
    const result = await this.#call("garth_send_message", { handoff_id: args.handoffId,
      realm_id: args.realmId, strand_id: args.strandId, body: args.body });
    return { eventId: String(result.event_id), commitId: String(result.commit_id) };
  }

  /** Rows authenticated by Garth's fresh authority chain and independent contiguous stream replica. */
  async garthReadMessages(args: { handoffId: string; realmId: string }): Promise<Array<Record<string, any>>> {
    const result = await this.#call("garth_read_messages", { handoff_id: args.handoffId, realm_id: args.realmId });
    if (!Array.isArray(result.messages)) throw new Error("Garth message read returned no row array");
    return result.messages;
  }

  async garthRetainedMessage(args: { handoffId: string; eventId: string }): Promise<Record<string, any>> {
    return this.#call("garth_retained_message", { handoff_id: args.handoffId, event_id: args.eventId });
  }

  /** Close stdin and let the bridge exit; safe to call twice. */
  async dispose(): Promise<void> {
    if (this.#child.exitCode !== null || this.#child.signalCode !== null) return;
    this.#child.stdin.end();
    this.#lines.close();
    await new Promise<void>((resolve) => {
      this.#child.once("exit", () => resolve());
      // A bridge that will not exit on closed stdin is a bug, but a test run
      // must not hang on it.
      setTimeout(() => {
        this.#child.kill();
        resolve();
      }, 5_000);
    });
  }
}

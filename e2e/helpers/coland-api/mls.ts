// MLS group lifecycle for API-level fixtures.
//
// Spec: crypto-media/encryption-and-audit.md §2.5 (a scope is end-to-end
// encrypted exactly when its `ak.mls.genesis` is accepted; §2.5.2 send gate),
// §2.4.1 (every membership change advances the scope's key-access revision, so
// new ciphertext waits for a covering Commit), §2.6 / §2.6.1 (KeyPackage claim,
// Add Commit and the producer-signed Welcome), device-lifecycle.md §9.
//
// All MLS state is produced by the SDK through `cotest-wire` (the `mls-*`
// commands in `crates/test-support/src/mls_wire.rs`); this module only moves
// opaque state blobs between those steps and the Station. The order follows
// `cotest/src/scenarios/mls_lifecycle_live.rs`.

import { createHash, createPrivateKey, createPublicKey, randomBytes } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import path from "node:path";
import { importAtIssuingStation } from "../private-membership-custody";
import { expect, type APIRequestContext } from "@playwright/test";
import { type ColandKey, colandBaseUrl, colandServiceId } from "../env";
import { authHeaders, expectJsonOk, wireErrCode } from "./request";
import { canonicalJson, cotestWire } from "./wire-client";
import type { KeyPackagesUploadResponseBody, MlsGroupValue } from "../generated/spec-wire-objects";
import { uint64Decimal, uint64Value } from "../uint64-decimal";
export type { MlsGroupValue } from "../generated/spec-wire-objects";
import {
  accountActorId,
  assertAuthoritySubmitOutcome,
  canonicalTimestamp,
  registeredEventSigningSeedB64url,
  registeredEventVerificationMethod,
  signedEventEnvelope,
  submitSignedEventApi,
  uuidV7,
} from "../coland-api";

/// One human device endpoint the harness holds a session and device key for.
export type MlsDevice = {
  id: string;
  deviceId: string;
  token: string;
  server?: ColandKey;
};

/// A joined member's own group state, ready to encrypt at `epoch`.
export type MlsMemberGroup = {
  realmId: string;
  groupState: string;
  epoch: string;
  groupStateRef: string;
};

type LeafMember = {
  actor_id: Record<string, unknown>;
  device_id: string;
  device_authorize_event_id: string;
  device_public_key_b64url: string;
};

type RealmMlsCreator = {
  owner: MlsDevice;
  groupState: string;
  members: LeafMember[];
};

type PendingJoin = {
  identityState: string;
  commitEventId: string;
  welcomeId: string;
  members: LeafMember[];
  producerPublicKey: string;
};

const realmMlsCreators = new Map<string, RealmMlsCreator>();
const pendingJoins = new Map<string, PendingJoin>();
const memberDevices = new Map<string, MlsDevice>();
const joinedMembers = new Map<string, MlsMemberGroup>();
const privateAdmissions = new Map<string, { receipt: Record<string, any>; claimRequestId: string; membershipCommitId?: string }>();

const admissionKey = (realm: string, actor: unknown) => `${realm}\0${canonicalJson(actor)}`;

export async function prepareFixtureMlsMembership(request: APIRequestContext, event: Record<string, any>,
  targetToken: string, targetServer: ColandKey | undefined, governanceGeneration: unknown, committer?: MlsDevice) {
  const candidates = [...realmMlsCreators].filter(([key]) => key.split("\0")[1] === canonicalJson({ kind: "realm", realm_id: event.realm_id }));
  if (candidates.length > 1) throw new Error("private admission needs one exact fixture-owned MLS group");
  const owner = committer ?? candidates[0]?.[1].owner;
  if (!owner) return undefined;
  const method = event.producer_proof?.verification_method;
  const deviceId = typeof method === "string" ? method.split("#", 2)[1] : undefined;
  const targetId = event.actor_id?.account_id?.principal_id;
  if (!deviceId || typeof targetId !== "string" || governanceGeneration === undefined) throw new Error("private admission needs its actual prepared author and generation");
  const target: MlsDevice = { id: targetId, deviceId, token: targetToken, server: targetServer };
  const signer = (device: MlsDevice, authorization: string) => ({ actor_id: accountActorId(device.id, device.server),
    endpoint: { kind: "device", device_id: device.deviceId }, authorization_event_ref: authorization,
    verification_method: deviceSigner(device).verificationMethod });
  const group = await readScopeMlsGroupCurrentApi(request, owner.token, event.realm_id, undefined, owner.server);
  if (!group) return undefined;
  const reservation = cotestWire<Record<string, any>>("mls-join-reservation", {
    event, group, governance_generation: String(governanceGeneration), admission_id: uuidV7(),
    target: signer(target, await deviceAuthorizeEventId(request, target)),
    committer: signer(owner, await deviceAuthorizeEventId(request, owner)),
    signing_seed_b64url: deviceSigner(target).signingSeedB64url,
  });
  const issueUrl = `${colandBaseUrl(owner.server)}/_arkret/self/mls/join-receipts/issue`;
  const issue = (body: unknown) => request.post(issueUrl, { headers: { ...authHeaders(owner.token, "POST", issueUrl), "content-type": "application/json" }, data: canonicalJson(body) });
  const claimRequestId = randomBytes(16).toString("base64url");
  const reserved = await expectJsonOk<Record<string, any>>(await issue({ event, reservation, claim_request_id: claimRequestId }), "reserve exact private membership");
  expect(canonicalJson(reserved.reservation)).toBe(canonicalJson(reservation));
  const commitment = cotestWire<Record<string, any>>("mls-join-commitment", { reservation, signing_seed_b64url: deviceSigner(owner).signingSeedB64url });
  const issued = await expectJsonOk<Record<string, any>>(await issue({ event, commitment }), "issue one-use private membership receipt");
  if (!issued.admission_receipt) throw new Error("the issuing Station returned no signed receipt");
  const issuerUrl = `${colandBaseUrl(owner.server)}/_arkret/open/services/${encodeURIComponent(colandServiceId(owner.server))}/resolution`;
  const issuer = await expectJsonOk<Record<string, any>>(await request.get(issuerUrl), "resolve actual receipt issuer");
  const custody = process.env.COTEST_PROVISION_CUSTODY_ROOT;
  if (!custody) throw new Error("private API admission needs run-owned durable executor custody");
  const directory = await mkdtemp(path.join(custody, "mls-executor-"));
  const delegated = cotestWire<{ delivery: Record<string, any>; executor_ack: Record<string, any> }>("mls-join-delegation", {
    event, receipt: issued.admission_receipt, issuer, signing_seed_b64url: deviceSigner(target).signingSeedB64url, custody_directory: directory,
  });
  const stationAck = JSON.parse(await importAtIssuingStation(colandBaseUrl(owner.server), canonicalJson(delegated.delivery)));
  const submission = cotestWire<Record<string, any>>("mls-join-confirm", { submission: delegated.delivery.submission,
    station_ack: stationAck, executor_ack: delegated.executor_ack });
  const pending = { receipt: issued.admission_receipt, claimRequestId, membershipCommitId: undefined as string | undefined };
  privateAdmissions.set(admissionKey(event.realm_id, event.actor_id), pending);
  return { submission, accepted: (commitId: string) => { pending.membershipCommitId = commitId; } };
}

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const CLAIM_LIFETIME_SECONDS = 240;

function realmKey(
  server: ColandKey | undefined,
  realmId: string,
  scopeRef: Record<string, unknown> = { kind: "realm", realm_id: realmId },
): string {
  return `${server ?? "default"}\0${canonicalJson(scopeRef)}`;
}

function joinKey(
  realmId: string,
  member: MlsDevice,
  scopeRef?: Record<string, unknown>,
): string {
  return `${realmKey(member.server, realmId, scopeRef)}\0${member.id}\0${member.deviceId}`;
}

function deviceSigner(device: MlsDevice): {
  verificationMethod: string;
  signingSeedB64url: string;
  publicKeyB64url: string;
} {
  const verificationMethod = registeredEventVerificationMethod(
    device.id,
    device.deviceId,
  );
  const signingSeedB64url = verificationMethod
    ? registeredEventSigningSeedB64url(device.id, verificationMethod)
    : undefined;
  if (!verificationMethod || !signingSeedB64url) {
    throw new Error(
      `no accepted device signer registered for ${device.id}/${device.deviceId}`,
    );
  }
  const privateKey = createPrivateKey({
    key: Buffer.concat([
      PKCS8_ED25519_PREFIX,
      Buffer.from(signingSeedB64url, "base64url"),
    ]),
    format: "der",
    type: "pkcs8",
  });
  const jwk = createPublicKey(privateKey).export({ format: "jwk" });
  if (typeof jwk.x !== "string") {
    throw new Error("Ed25519 device key has no public component");
  }
  return { verificationMethod, signingSeedB64url, publicKeyB64url: jwk.x };
}

function endpointInput(device: MlsDevice): Record<string, unknown> {
  const signer = deviceSigner(device);
  return {
    actor_id: accountActorId(device.id, device.server),
    device_id: device.deviceId,
    verification_method: signer.verificationMethod,
    signing_seed_b64url: signer.signingSeedB64url,
  };
}

/// The accepted `ak.device.authorize` Event of the session's own device, as
/// the Account Station projects it in the account viewer.
async function deviceAuthorizeEventId(
  request: APIRequestContext,
  device: MlsDevice,
): Promise<string> {
  const url = `${colandBaseUrl(device.server)}/_arkret/self/account/viewer`;
  const viewer = await expectJsonOk<{
    devices?: Array<{ device_id?: unknown; authorized_event_ref?: unknown }>;
  }>(
    await request.get(url, { headers: authHeaders(device.token, "GET", url) }),
    `read account viewer for ${device.deviceId}`,
  );
  const row = (viewer.devices ?? []).find(
    (candidate) => candidate.device_id === device.deviceId,
  );
  const eventRef = row?.authorized_event_ref;
  if (typeof eventRef !== "string" || !eventRef.startsWith("ak:event:")) {
    throw new Error(
      `account viewer has no accepted authorization for ${device.deviceId}`,
    );
  }
  return eventRef;
}

/// Upload one epoch-0 public MLS state Blob (GroupInfo or ratchet tree).
///
/// encryption-and-audit.md section 5.1.2: the Genesis material is public MLS
/// state the creator uploads through `ak.self.blob.*` as a content-addressed
/// Blob, which the governance Station verifies and keeps as a public Blob. It
/// is no `plaintext_data_class` private content and carries no encryption
/// envelope. The request is the canonical `BlobUploadRequestBody`
/// (blob-operations.schema.json): `content`, `size_bytes` and the owning
/// `realm_id` and the required JSON `encryption: null` classification are
/// multipart form fields.
async function uploadPublicBlob(
  request: APIRequestContext,
  device: MlsDevice,
  realmId: string,
  bytesB64url: string,
): Promise<string> {
  const url = `${colandBaseUrl(device.server)}/_arkret/self/blob/upload`;
  const bytes = Buffer.from(bytesB64url, "base64url");
  const body = await expectJsonOk<{ blob_ref?: unknown }>(
    await request.post(url, {
      headers: authHeaders(device.token, "POST", url),
      multipart: {
        size_bytes: String(bytes.length),
        realm_id: realmId,
        encryption: "null",
        content: {
          name: "blob.bin",
          mimeType: "application/octet-stream",
          buffer: bytes,
        },
      },
    }),
    "upload MLS public group state Blob",
  );
  const expectedRef = `ak:blob:sha256:${createHash("sha256").update(bytes).digest("hex")}`;
  if (body.blob_ref !== expectedRef) {
    throw new Error(
      `MLS public state Blob upload returned ${String(body.blob_ref)}, expected its content address ${expectedRef}`,
    );
  }
  return expectedRef;
}

async function committedEventFullView(
  request: APIRequestContext,
  reader: MlsDevice,
  eventId: string,
): Promise<{ commit: Record<string, unknown>; event: Record<string, unknown> }> {
  const url = `${colandBaseUrl(reader.server)}/_arkret/self/committed-events/${eventId}`;
  let view: { commit?: Record<string, unknown>; event?: Record<string, unknown> } = {};
  await expect
    .poll(
      async () => {
        const response = await request.get(url, {
          headers: authHeaders(reader.token, "GET", url),
        });
        if (!response.ok()) return response.status();
        view = (await response.json()) as typeof view;
        return view.event?.event_id === eventId && view.commit ? 200 : 0;
      },
      {
        message: `accepted MLS Commit ${eventId} is readable`,
        timeout: 30_000,
        intervals: [250, 500, 1_000],
      },
    )
    .toBe(200);
  return { commit: view.commit!, event: view.event! };
}

/// The scope's current `mls_group` typed result from the caller-visible
/// Realm state snapshot (realm-state-snapshot.schema.json
/// `current_state_entries`), or `undefined` before any accepted Genesis.
export async function readScopeMlsGroupCurrentApi(
  request: APIRequestContext,
  token: string,
  realmId: string,
  scopeRef: Record<string, unknown> = { kind: "realm", realm_id: realmId },
  server?: ColandKey,
): Promise<MlsGroupValue | undefined> {
  const url = new URL(`${colandBaseUrl(server)}/_arkret/self/realm-state-snapshot/head`);
  url.searchParams.set("realm_id", realmId);
  const deadline = Date.now() + 30_000;
  let response;
  for (;;) {
    response = await request.get(url.toString(), {
      headers: authHeaders(token, "GET", url.toString()),
    });
    if (response.status() !== 503 || Date.now() >= deadline) break;
    const problem: unknown = await response.json().catch(() => undefined);
    if (wireErrCode(problem) !== "realm_state_snapshot_unavailable") break;
    // Snapshot schema section 3 requires one complete durable cut. A raced
    // read is retried; no cached row or partial response stands in for it.
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  const snapshot = await expectJsonOk<{
    current_state_entries?: Array<{
      selector?: { kind?: unknown; scope_ref?: unknown };
      value?: unknown;
    }>;
  }>(
    response,
    `read Realm state snapshot for ${realmId}`,
  );
  const scopeKey = canonicalJson(scopeRef);
  const entries = (snapshot.current_state_entries ?? []).filter(
    (entry) =>
      entry.selector?.kind === "mls_group" &&
      canonicalJson(entry.selector.scope_ref) === scopeKey,
  );
  if (entries.length > 1) {
    throw new Error(`Realm snapshot carries ${entries.length} mls_group results for one scope`);
  }
  const value = entries[0]?.value as MlsGroupValue | undefined;
  if (value !== undefined) {
    uint64Decimal(value.epoch);
    uint64Decimal(value.current_key_access_revision);
    uint64Decimal(value.covered_key_access_revision);
  }
  return value;
}

/// Activate MLS for the Realm scope: the owner's device founds the epoch-zero
/// group and the governance Station accepts its `ak.mls.genesis`.
export async function activateRealmMlsApi(
  request: APIRequestContext,
  owner: MlsDevice,
  realmId: string,
  opts: { stationId?: string; scopeRef?: Record<string, unknown> } = {},
): Promise<string> {
  const genesis = cotestWire<{
    cipher_suite: string;
    governance_binding: Record<string, unknown>;
    creator_leaf_authority: Record<string, unknown>;
    group_info_b64url: string;
    ratchet_tree_b64url: string;
    group_state: string;
  }>("mls-genesis", {
    endpoint: endpointInput(owner),
    device_authorize_event_id: await deviceAuthorizeEventId(request, owner),
    realm_id: realmId,
    ...(opts.scopeRef ? { scope_ref: opts.scopeRef } : {}),
  });
  const groupInfoRef = await uploadPublicBlob(
    request,
    owner,
    realmId,
    genesis.group_info_b64url,
  );
  const ratchetTreeRef = await uploadPublicBlob(
    request,
    owner,
    realmId,
    genesis.ratchet_tree_b64url,
  );
  const createdAt = canonicalTimestamp();
  const event = signedEventEnvelope({
    actorId: owner.id,
    server: owner.server,
    stationId: opts.stationId,
    realmId,
    kind: "ak.mls.genesis",
    scopeRef: opts.scopeRef,
    createdAt,
    payload: {
      cipher_suite: genesis.cipher_suite,
      group_info_ref: groupInfoRef,
      ratchet_tree_ref: ratchetTreeRef,
      governance_binding: genesis.governance_binding,
      creator_leaf_authority: genesis.creator_leaf_authority,
      created_at: createdAt,
    },
  });
  await submitSignedEventApi(request, owner.token, event, {
    server: owner.server,
    context: `accept MLS Genesis for ${realmId}`,
  });
  const creatorAuthority = genesis.creator_leaf_authority as {
    authorization_event_ref: string;
  };
  realmMlsCreators.set(realmKey(owner.server, realmId, opts.scopeRef), {
    owner,
    groupState: genesis.group_state,
    members: [
      {
        actor_id: accountActorId(owner.id, owner.server, opts.stationId),
        device_id: owner.deviceId,
        device_authorize_event_id: creatorAuthority.authorization_event_ref,
        device_public_key_b64url: deviceSigner(owner).publicKeyB64url,
      },
    ],
  });
  return String(event.event_id);
}

/// Add one joined member's device to the Realm group: the member publishes a
/// KeyPackage, the group creator claims it, and one inline Add Commit that
/// covers the scope's current key-access revision carries the Welcome naming
/// the claim. The member joins later with `joinRealmMlsWelcomeApi`.
export async function addRealmMlsMemberApi(
  request: APIRequestContext,
  realmId: string,
  member: MlsDevice,
  opts: { server?: ColandKey; scopeRef?: Record<string, unknown>; membershipCommitId?: string } = {},
): Promise<{ commitEventId: string; welcome: Record<string, unknown> }> {
  const creator = realmMlsCreators.get(realmKey(opts.server, realmId, opts.scopeRef));
  if (!creator) {
    throw new Error(`Realm ${realmId} has no MLS group founded by this harness`);
  }
  const owner = creator.owner;
  const ownerSigner = deviceSigner(owner);
  const memberSigner = deviceSigner(member);

  const published = cotestWire<{
    upload_request: Record<string, unknown>;
    identity_state: string;
  }>("mls-keypackages", { endpoint: endpointInput(member), count: 1 });
  const uploadUrl = `${colandBaseUrl(member.server)}/_arkret/self/keys/keypackages/upload`;
  const uploaded = await expectJsonOk<KeyPackagesUploadResponseBody>(
    await request.post(uploadUrl, {
      headers: {
        ...authHeaders(member.token, "POST", uploadUrl),
        "content-type": "application/json",
      },
      data: canonicalJson(published.upload_request),
    }),
    `publish MLS KeyPackage for ${member.id}`,
  );
  expect(uploaded.accepted_count, `KeyPackage of ${member.id} was not published`).toBe(1);
  expect(uploaded.rejections ?? []).toEqual([]);

  const ownerAccount = accountActorId(owner.id, owner.server).account_id;
  const admission = privateAdmissions.get(admissionKey(realmId, accountActorId(member.id, member.server)));
  if (admission && !admission.membershipCommitId) throw new Error("first leaf needs its exact accepted membership Commit");
  const allocationBase = opts.membershipCommitId && !admission
    ? await readScopeMlsGroupCurrentApi(request, owner.token, realmId, opts.scopeRef, owner.server)
    : undefined;
  if (opts.membershipCommitId && !admission && !allocationBase) {
    throw new Error(`Realm ${realmId} has no accepted Genesis for first-leaf authorization`);
  }
  const claimBody = cotestWire<{ claim_request_id: string }>(
    "mls-keypackage-claim-request",
    {
      requester: {
        account_id: ownerAccount,
        device_id: owner.deviceId,
        verification_method: ownerSigner.verificationMethod,
        device_authorize_event_id: creator.members[0]!.device_authorize_event_id,
        signing_seed_b64url: ownerSigner.signingSeedB64url,
      },
      target_account_id: accountActorId(member.id, member.server).account_id,
      target_device_id: member.deviceId,
      realm_id: realmId,
      ...(opts.scopeRef ? { scope_ref: opts.scopeRef } : {}),
      source_id: colandServiceId(owner.server),
      destination_id: colandServiceId(member.server),
      claim_request_id: admission?.claimRequestId ?? randomBytes(16).toString("base64url"),
      lifetime_seconds: CLAIM_LIFETIME_SECONDS,
      ...(admission ? { mls_join_admission_receipt: admission.receipt, target_membership_commit_id: admission.membershipCommitId } : {}),
      ...(opts.membershipCommitId && !admission ? {
        leaf_allocation: {
          genesis_event_ref: allocationBase!.genesis_event_ref,
          target_membership_commit_id: opts.membershipCommitId,
          target: {
            account_id: accountActorId(member.id, member.server).account_id,
            device_id: member.deviceId,
            verification_method: memberSigner.verificationMethod,
            device_authorize_event_id: await deviceAuthorizeEventId(request, member),
            signing_seed_b64url: memberSigner.signingSeedB64url,
          },
        },
      } : {}),
    },
  );
  const claimUrl = `${colandBaseUrl(owner.server)}/_arkret/self/keys/keypackages/claim`;
  const claimed = await expectJsonOk<{ claims?: Array<Record<string, unknown>> }>(
    await request.post(claimUrl, {
      headers: {
        ...authHeaders(owner.token, "POST", claimUrl),
        "content-type": "application/json",
        "idempotency-key": claimBody.claim_request_id,
      },
      data: canonicalJson(claimBody),
    }),
    `claim MLS KeyPackage of ${member.id}`,
  );
  const claims = claimed.claims ?? [];
  expect(claims, `claim of ${member.id} selects exactly one KeyPackage`).toHaveLength(1);
  const claim = claims[0]!;
  const memberAuthorizeEventId = claim.device_authorize_event_id;
  if (typeof memberAuthorizeEventId !== "string") {
    throw new Error(`claim of ${member.id} does not name its device authorization`);
  }

  const current = await readScopeMlsGroupCurrentApi(
    request,
    owner.token,
    realmId,
    opts.scopeRef,
    owner.server,
  );
  if (!current) {
    throw new Error(`Realm ${realmId} has no accepted MLS group`);
  }
  const added = cotestWire<{
    commit_payload: Record<string, unknown>;
    welcome: Record<string, unknown>;
    group_state: string;
    group_info_b64url: string;
    ratchet_tree_b64url: string;
  }>("mls-add-member", {
    group_state: creator.groupState,
    claim,
    base_group_state_ref: current.current_mls_commit_event_ref,
    key_access_revision: current.current_key_access_revision,
  });
  const groupInfoRef = await uploadPublicBlob(request, owner, realmId, added.group_info_b64url);
  const ratchetTreeRef = await uploadPublicBlob(request, owner, realmId, added.ratchet_tree_b64url);
  expect(groupInfoRef).toBe(added.commit_payload.group_info_ref);
  expect(ratchetTreeRef).toBe(added.commit_payload.ratchet_tree_ref);
  const commitEvent = signedEventEnvelope({
    actorId: owner.id,
    server: owner.server,
    realmId,
    kind: "ak.mls.commit",
    scopeRef: opts.scopeRef,
    payload: added.commit_payload,
  });
  const welcome = cotestWire<Record<string, unknown>>("mls-welcome-delivery", {
    commit_event: commitEvent,
    recipient_actor_id: accountActorId(member.id, member.server),
    recipient_device_id: member.deviceId,
    welcome: added.welcome,
    signing_seed_b64url: ownerSigner.signingSeedB64url,
  });
  const eventsUrl = `${colandBaseUrl(owner.server)}/_arkret/self/events`;
  const context = `Add Commit for ${member.id}`;
  const outcome = await expectJsonOk<Record<string, unknown>>(
    await request.post(eventsUrl, {
      headers: {
        ...authHeaders(owner.token, "POST", eventsUrl),
        "content-type": "application/json",
      },
      data: canonicalJson({
        commit_event: commitEvent,
        welcomes: [welcome],
        idempotency_key: uuidV7(),
      }),
    }),
    context,
  );
  assertAuthoritySubmitOutcome(outcome, commitEvent, context);

  const commitEventId = String(commitEvent.event_id);
  const accepted = await committedEventFullView(request, owner, commitEventId);
  const members = [
    ...creator.members,
    {
      actor_id: accountActorId(member.id, member.server),
      device_id: member.deviceId,
      device_authorize_event_id: memberAuthorizeEventId,
      device_public_key_b64url: memberSigner.publicKeyB64url,
    },
  ];
  const installed = cotestWire<{ group_state: string; epoch: string }>(
    "mls-install-commit",
    {
      group_state: added.group_state,
      accepted_commit: accepted,
      base: current,
      members,
    },
  );
  expect(uint64Value(installed.epoch)).toBe(uint64Value(current.epoch) + 1n);
  creator.groupState = installed.group_state;
  creator.members = members;
  pendingJoins.set(joinKey(realmId, member, opts.scopeRef), {
    identityState: published.identity_state,
    commitEventId,
    welcomeId: String(welcome.welcome_id),
    members,
    producerPublicKey: ownerSigner.publicKeyB64url,
  });
  memberDevices.set(joinKey(realmId, member, opts.scopeRef), member);
  return { commitEventId, welcome };
}

/// The member reads its Welcome from its own recipient queue, verifies it
/// against the accepted Commit and joins at that Commit's epoch. A member must
/// join from the most recent Add to encrypt at the current epoch.
export async function joinRealmMlsWelcomeApi(
  request: APIRequestContext,
  realmId: string,
  member: MlsDevice,
  opts: { scopeRef?: Record<string, unknown> } = {},
): Promise<MlsMemberGroup> {
  const pending = pendingJoins.get(joinKey(realmId, member, opts.scopeRef));
  if (!pending) {
    throw new Error(`no MLS Welcome was admitted for ${member.id} in ${realmId}`);
  }
  const queueUrl = `${colandBaseUrl(member.server)}/_arkret/self/device-messages`;
  let welcome: Record<string, unknown> | undefined;
  let ackToken: string | undefined;
  await expect
    .poll(
      async () => {
        const page = await expectJsonOk<{
          deliveries?: Array<Record<string, unknown>>;
          acknowledgement_token?: string;
        }>(
          await request.get(queueUrl, {
            headers: authHeaders(member.token, "GET", queueUrl),
          }),
          `read recipient queue of ${member.id}`,
        );
        welcome = (page.deliveries ?? [])
          .filter((delivery) => delivery.delivery_kind === "mls_welcome")
          .map((delivery) => delivery.mls_welcome as Record<string, unknown>)
          .find((candidate) => candidate?.welcome_id === pending.welcomeId);
        ackToken = page.acknowledgement_token;
        return welcome !== undefined;
      },
      {
        message: `MLS Welcome for ${member.id} reaches its recipient queue`,
        timeout: 30_000,
        intervals: [250, 500, 1_000],
      },
    )
    .toBe(true);
  const accepted = await committedEventFullView(
    request,
    member,
    pending.commitEventId,
  );
  const joined = cotestWire<{ group_state: string; epoch: string }>(
    "mls-join-welcome",
    {
      identity_state: pending.identityState,
      actor_id: accountActorId(member.id, member.server),
      device_id: member.deviceId,
      welcome,
      accepted_commit: accepted,
      producer_public_key_b64url: pending.producerPublicKey,
      members: pending.members,
    },
  );
  if (ackToken) {
    const ackUrl = `${queueUrl}/ack`;
    await expectJsonOk(
      await request.post(ackUrl, {
        headers: {
          ...authHeaders(member.token, "POST", ackUrl),
          "content-type": "application/json",
        },
        data: canonicalJson({ acknowledgement_token: ackToken }),
      }),
      `ACK recipient queue of ${member.id}`,
    );
  }
  pendingJoins.delete(joinKey(realmId, member, opts.scopeRef));
  const group = {
    realmId,
    groupState: joined.group_state,
    epoch: uint64Decimal(joined.epoch),
    groupStateRef: pending.commitEventId,
  };
  joinedMembers.set(joinKey(realmId, member, opts.scopeRef), group);
  return group;
}

/// Resolve only an endpoint whose real private group this fixture established.
/// A receiver is selected by its exact authenticated session, never the sender.
export async function scopeMlsMemberGroupApi(
  request: APIRequestContext,
  token: string,
  realmId: string,
  scopeRef: Record<string, unknown>,
  sender?: { actorId: string; deviceId: string },
  server?: ColandKey,
): Promise<MlsMemberGroup> {
  const scopeKey = realmKey(server, realmId, scopeRef);
  const creator = realmMlsCreators.get(scopeKey);
  const matches = (device: MlsDevice) => sender
    ? device.id === sender.actorId && device.deviceId === sender.deviceId
    : device.token === token;
  if (creator && matches(creator.owner)) {
    return realmMlsCreatorGroupApi(request, realmId, { scopeRef, server });
  }
  const candidates = [...memberDevices.entries()].filter(
    ([key, device]) => key.startsWith(`${scopeKey}\0`) && matches(device),
  );
  if (candidates.length !== 1) {
    throw new Error("Signal endpoint has no unique fixture-owned MLS group");
  }
  const [key, device] = candidates[0]!;
  const group = joinedMembers.get(key) ?? await joinRealmMlsWelcomeApi(
    request, realmId, device, { scopeRef },
  );
  const current = await readScopeMlsGroupCurrentApi(request, token, realmId, scopeRef, server);
  if (!current || group.groupStateRef !== current.current_mls_commit_event_ref ||
      group.epoch !== current.epoch) {
    throw new Error("Signal endpoint has not installed the accepted current MLS epoch");
  }
  return group;
}

/// The group creator's own endpoint as an encrypting member at the scope's
/// accepted current epoch. The creator installed every Add Commit this harness
/// admitted, so its state is at `current_mls_commit_event_ref`; encrypting
/// through the returned group advances that same creator state.
export async function realmMlsCreatorGroupApi(
  request: APIRequestContext,
  realmId: string,
  opts: { server?: ColandKey; scopeRef?: Record<string, unknown> } = {},
): Promise<MlsMemberGroup> {
  const creator = realmMlsCreators.get(realmKey(opts.server, realmId, opts.scopeRef));
  if (!creator) {
    throw new Error(`Realm ${realmId} has no MLS group founded by this harness`);
  }
  const current = await readScopeMlsGroupCurrentApi(
    request,
    creator.owner.token,
    realmId,
    opts.scopeRef ?? { kind: "realm", realm_id: realmId },
    opts.server,
  );
  if (!current) {
    throw new Error(`Realm ${realmId} has no accepted MLS group`);
  }
  return {
    realmId,
    epoch: current.epoch,
    groupStateRef: current.current_mls_commit_event_ref,
    get groupState() {
      return creator.groupState;
    },
    set groupState(next: string) {
      creator.groupState = next;
    },
  };
}

import { caseMap } from "../case-state.ts";
import { verifiedSnapshot } from "../snapshot-pages";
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

import { snapshotBody } from "../snapshot-url";
import { createHash, createPrivateKey, createPublicKey, randomBytes } from "node:crypto";
import { expect, type APIRequestContext } from "@playwright/test";
import { type ColandKey, colandBaseUrl, colandServiceId } from "../env";
import { authHeaders, expectJsonOk } from "./request";
import { readCurrentSnapshot } from "../direct-current-snapshot";
import { canonicalJson, cotestWire } from "./wire-client";
import type { KeyPackagesUploadResponseBody, MlsGroupValue } from "../generated/spec-wire-objects";
import { uint64Decimal, uint64Value } from "../uint64-decimal";
export type { MlsGroupValue } from "../generated/spec-wire-objects";
import {
  verifyRegisteredEventSignerDeviceApi,
  accountActorId,
  assertAuthoritySubmitOutcome,
  canonicalTimestamp,
  registeredEventSigningSeedB64url,
  registeredEventVerificationMethod,
  signedEventEnvelope,
  submitSignedEventApi,
  uuidV7,
} from "../coland-api";

// event-payload.schema.json#/$defs/mls_commit_payload. Read only the
// governance binding of the accepted Commit, with lossless wire integers.
export function mlsCommitEpochs(event: Record<string, unknown>) {
  if (event.kind !== "ak.mls.commit") throw new Error("Expected an MLS Commit");
  const payload = event.payload as Record<string, unknown>;
  const binding = payload.governance_binding as Record<string, unknown>;
  const previous = uint64Value(binding.previous_epoch);
  const next = uint64Value(binding.next_epoch);
  expect(next, "an accepted MLS Commit advances exactly one epoch").toBe(previous + 1n);
  return { previous, next };
}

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

const realmMlsCreators = caseMap<string, RealmMlsCreator>();
const pendingJoins = caseMap<string, PendingJoin>();
const memberDevices = caseMap<string, MlsDevice>();
const joinedMembers = caseMap<string, MlsMemberGroup>();
const privateAdmissions = caseMap<string, { event: Record<string, any>; claimRequestId: string; membershipCommitId?: string }>();

const admissionKey = (realm: string, actor: unknown) => `${realm}\0${canonicalJson(actor)}`;

export async function prepareFixtureMlsMembership(request: APIRequestContext, event: Record<string, any>,
  targetToken: string, targetServer: ColandKey | undefined, governanceGeneration: unknown, committer?: MlsDevice) {
  const candidates = [...realmMlsCreators].filter(([key]) => key.split("\0")[1] === canonicalJson(event.scope_ref));
  if (candidates.length > 1) throw new Error("private admission needs one exact fixture-owned MLS group");
  const owner = committer ?? candidates[0]?.[1].owner;
  if (!owner) return undefined;
  const method = event.producer_proof?.verification_method;
  const deviceId = typeof method === "string" ? method.split("#", 2)[1] : undefined;
  const targetId = event.actor_id?.account_id?.principal_id;
  if (!deviceId || typeof targetId !== "string" || governanceGeneration === undefined) throw new Error("private admission needs its actual prepared author and generation");
  const target: MlsDevice = { id: targetId, deviceId, token: targetToken, server: targetServer };
  const signer = (device: MlsDevice, authorization: string) => ({ actor_id: accountActorId(device.id, device.server),
    endpoint: { kind: "device", device_id: device.deviceId }, authorization_event_id: authorization,
    verification_method: deviceSigner(device).verificationMethod });
  const grant = cotestWire<Record<string, any>>("mls-join-grant", {
    event, admission_token: uuidV7(), target: signer(target, await deviceAuthorizeEventId(request, target)),
    signing_seed_b64url: deviceSigner(target).signingSeedB64url,
  });
  const submission = cotestWire<Record<string, any>>("mls-join-membership", {
    event, grant, signing_seed_b64url: deviceSigner(target).signingSeedB64url,
  });
  const pending = { event, claimRequestId: randomBytes(16).toString("base64url"), membershipCommitId: undefined as string | undefined };
  privateAdmissions.set(admissionKey(event.scope_ref.realm_id, event.actor_id), pending);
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

export async function endpointInput(request: APIRequestContext, device: MlsDevice): Promise<Record<string, unknown>> {
  const signer = deviceSigner(device);
  return {
    endpoint_auth_bundle: await verifyRegisteredEventSignerDeviceApi(request, device.token, {
      actorId: device.id, accountId: accountActorId(device.id, device.server).account_id,
      deviceId: device.deviceId, verificationMethod: signer.verificationMethod, server: device.server,
    }),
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
    devices?: Array<{ device_id?: unknown; authorized_event_id?: unknown }>;
  }>(
    await request.get(url, { headers: authHeaders(device.token, "GET", url) }),
    `read account viewer for ${device.deviceId}`,
  );
  const row = (viewer.devices ?? []).find(
    (candidate) => candidate.device_id === device.deviceId,
  );
  const eventRef = row?.authorized_event_id;
  if (typeof eventRef !== "string" || !eventRef.startsWith("ak:event:")) {
    throw new Error(
      `account viewer has no accepted authorization for ${device.deviceId}`,
    );
  }
  return eventRef;
}

function publicGroupBlobRef(bytesB64url: string): string {
  const digest = createHash("sha256").update(Buffer.from(bytesB64url, "base64url")).digest();
  return `ak:blob:${Buffer.concat([Buffer.from([0x01]), digest]).toString("base64url")}`;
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
/// verified page entries), or `undefined` before any accepted Genesis.
export async function readScopeMlsGroupCurrentApi(
  request: APIRequestContext,
  token: string,
  realmId: string,
  scopeRef: Record<string, unknown> = { kind: "realm", realm_id: realmId },
  server?: ColandKey,
): Promise<MlsGroupValue | undefined> {
  const url = new URL(`${colandBaseUrl(server)}/_arkret/self/realm-state-snapshots/head/resolve`);
  const snapshot = await readCurrentSnapshot(
    timeout => request.post(url.toString(), {
      data: snapshotBody(realmId), headers: authHeaders(token, "POST", url.toString()), timeout,
    }),
    body => verifiedSnapshot(request, colandBaseUrl(server), token, realmId, body),
    { timeoutMs: 30_000 },
  );
  const scopeKey = canonicalJson(scopeRef);
  const entries = snapshot.entries.filter(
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
    endpoint: await endpointInput(request, owner),
    device_authorize_event_id: await deviceAuthorizeEventId(request, owner),
    realm_id: realmId,
    ...(opts.scopeRef ? { scope_ref: opts.scopeRef } : {}),
  });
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
      group_info_ref: publicGroupBlobRef(genesis.group_info_b64url),
      ratchet_tree_ref: publicGroupBlobRef(genesis.ratchet_tree_b64url),
      governance_binding: genesis.governance_binding,
      creator_leaf_authority: genesis.creator_leaf_authority,
    },
  });
  await submitSignedEventApi(request, owner.token, event, {
    server: owner.server,
    context: `accept MLS Genesis for ${realmId}`,
    mlsGroupStateMaterial: {
      group_info_base64url: genesis.group_info_b64url,
      ratchet_tree_base64url: genesis.ratchet_tree_b64url,
    },
  });
  const creatorAuthority = genesis.creator_leaf_authority as {
    authorization_event_id: string;
  };
  realmMlsCreators.set(realmKey(owner.server, realmId, opts.scopeRef), {
    owner,
    groupState: genesis.group_state,
    members: [
      {
        actor_id: accountActorId(owner.id, owner.server, opts.stationId),
        device_id: owner.deviceId,
        device_authorize_event_id: creatorAuthority.authorization_event_id,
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
  }>("mls-keypackages", { endpoint: await endpointInput(request, member), count: 1 });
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
  expect(uploaded).not.toHaveProperty("rejections");
  if (uploaded.keypackage_refs !== undefined) {
    expect(uploaded.keypackage_refs).toEqual([expect.stringMatching(/^sha256:[0-9a-f]{64}$/)]);
    expect(published.upload_request.keypackages).toMatchObject([
      { keypackage_ref: uploaded.keypackage_refs[0] },
    ]);
  }

  const ownerAccount = accountActorId(owner.id, owner.server).account_id;
  const admission = privateAdmissions.get(admissionKey(realmId, accountActorId(member.id, member.server)));
  if (admission && !admission.membershipCommitId) throw new Error("first leaf needs its exact accepted membership Commit");
  const allocationBase = opts.membershipCommitId && !admission
    ? await readScopeMlsGroupCurrentApi(request, owner.token, realmId, opts.scopeRef, owner.server)
    : undefined;
  if (opts.membershipCommitId && !admission && !allocationBase) {
    throw new Error(`Realm ${realmId} has no accepted Genesis for first-leaf authorization`);
  }
  const claimBody = cotestWire<{ claim_request_token: string }>(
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
      claim_request_token: admission?.claimRequestId ?? randomBytes(16).toString("base64url"),
      lifetime_seconds: CLAIM_LIFETIME_SECONDS,
      ...(admission ? { target_membership_commit_id: admission.membershipCommitId } : {}),
      ...(opts.membershipCommitId && !admission ? {
        leaf_allocation: {
          genesis_event_id: allocationBase!.genesis_event_id,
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
        "idempotency-key": claimBody.claim_request_token,
      },
      data: canonicalJson(claimBody),
    }),
    `claim MLS KeyPackage of ${member.id}`,
  );
  const claims = claimed.claims ?? [];
  expect(claims, `claim of ${member.id} selects exactly one KeyPackage`).toHaveLength(1);
  const claim = claims[0]!;
  expect(claim.actor_id).toEqual(accountActorId(member.id, member.server));
  expect(claim.endpoint).toEqual({ kind: "device", device_id: member.deviceId });
  const memberAuthorizeEventId = claim.authorization_event_id;
  expect(claim.claim_attestation).toMatchObject({
    actor_id: claim.actor_id,
    endpoint: claim.endpoint,
    authorization_event_id: memberAuthorizeEventId,
  });
  for (const field of ["device_id", "agent_verification_method", "device_authorize_event_id", "agent_key_authorize_event_id"]) {
    expect(claim).not.toHaveProperty(field);
  }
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
    base_group_state_ref: current.current_mls_commit_event_id,
    key_access_revision: current.current_key_access_revision,
  });
  expect(publicGroupBlobRef(added.group_info_b64url)).toBe(added.commit_payload.group_info_ref);
  expect(publicGroupBlobRef(added.ratchet_tree_b64url)).toBe(added.commit_payload.ratchet_tree_ref);
  if (admission) {
    const original = await committedEventFullView(request, member, admission.event.event_id);
    if (original.commit.commit_id !== admission.membershipCommitId) {
      throw new Error("The signed claim must match the accepted membership Commit");
    }
  }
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
        "Idempotency-Key": uuidV7(),
      },
      data: canonicalJson({
        commit_event: commitEvent,
        welcomes: [welcome],
        mls_group_state_material: {
          group_info_base64url: added.group_info_b64url,
          ratchet_tree_base64url: added.ratchet_tree_b64url,
        },
      }),
    }),
    context,
  );
  assertAuthoritySubmitOutcome(outcome, commitEvent, context);

  const commitEventId = String(commitEvent.event_id);
  const accepted = await committedEventFullView(request, owner, commitEventId);
  if (admission) privateAdmissions.delete(admissionKey(realmId, accountActorId(member.id, member.server)));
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
  let ackIndex = -1;
  await expect
    .poll(
      async () => {
        let cursor: string | undefined;
        const seen = new Set<string>();
        do {
          const url = cursor ? queueUrl + "?cursor=" + encodeURIComponent(cursor) : queueUrl;
          const page = await expectJsonOk<{
            deliveries: Array<Record<string, unknown>>;
            acknowledgement_token?: string;
            next_cursor?: string;
            has_more: boolean;
          }>(
            await request.get(url, {
              headers: authHeaders(member.token, "GET", url),
            }),
            "read recipient queue of " + member.id,
          );
          if (page.deliveries.length > 100 ||
              Boolean(page.acknowledgement_token) !== (page.deliveries.length > 0) ||
              Boolean(page.next_cursor) !== page.has_more) {
            throw new Error("invalid recipient page");
          }
          ackIndex = page.deliveries.findIndex((delivery) =>
            delivery.delivery_kind === "mls_welcome" &&
            (delivery.mls_welcome as Record<string, unknown>)?.welcome_id === pending.welcomeId);
          if (ackIndex >= 0) {
            welcome = page.deliveries[ackIndex]!.mls_welcome as Record<string, unknown>;
            ackToken = page.acknowledgement_token;
            return true;
          }
          cursor = page.next_cursor;
          if (cursor) {
            if (seen.has(cursor) || seen.size >= 32) throw new Error("invalid recipient continuation");
            seen.add(cursor);
          }
        } while (cursor);
        return false;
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
        data: canonicalJson({ acknowledgement_token: ackToken, acknowledged_indices: [ackIndex] }),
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
  if (!current || group.groupStateRef !== current.current_mls_commit_event_id ||
      group.epoch !== current.epoch) {
    throw new Error("Signal endpoint has not installed the accepted current MLS epoch");
  }
  return group;
}

/// The group creator's own endpoint as an encrypting member at the scope's
/// accepted current epoch. The creator installed every Add Commit this harness
/// admitted, so its state is at `current_mls_commit_event_id`; encrypting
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
    groupStateRef: current.current_mls_commit_event_id,
    get groupState() {
      return creator.groupState;
    },
    set groupState(next: string) {
      creator.groupState = next;
    },
  };
}

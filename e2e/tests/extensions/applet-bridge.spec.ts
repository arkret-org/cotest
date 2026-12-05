// Applet bridge (Service-only installation and independent Bot/Ghost actors)
// Contract: e2e/scenarios/extensions/applet-bridge.md
// Spec: extensions/applet-integration.md §3-§5, extensions/applet-schema.md

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import { activateRealmMlsApi, addRealmMlsMemberApi } from "../../helpers/coland-api/mls";
import { uint64Value } from "../../helpers/uint64-decimal";
import { encodeEd25519PubkeyMultibase, ed25519PrivateKeySeedB64url } from "../../helpers/encoding";
import {
  expect,
  operationSelector,
  test,
  type APIRequestContext,
  type APIResponse,
} from "../../helpers/arkret-test";
import {
  mockAppletRegistryBaseUrl,
  colandBaseUrl,
  colandServiceDid,
  colandServiceId,
} from "../../helpers/env";
import {
  accountActorId,
  authHeaders,
  canonicalEventTimestamp,
  requireDidCoreId,
  canonicalTimestamp,
  canonicalJson,
  cotestWire,
  sdkEventDerivedIds,
  sdkEventEnvelopeProof,
  createRealmApi,
  joinRealmMemberByInviteApi,
  sendMessageApi,
  discoverRealmAuthorityRootRef,
  currentActorIdApi,
  queryRealmEventsApi,
  rawSubmitSignedEventApi,
  prepareSignedEventBatchSubmissionsApi,
  projectDidToCoreId,
  realmAuthorityRootRef,
  retypeEventDerivedId,
  resolveDefaultStrandId,
  signedEventEnvelope,
  signedRealmGenesisEnvelope,
  submitSignedEventApi,
  typedId,
  serviceActorId,
  sha256CanonicalJson,
  wireErrCode,
} from "../../helpers/coland-api";
import {
  assertJointStackNotRequired,
  ensureRegistered,
  issueUserSession,
  openDpopUserPage,
  uniqueUser,
} from "../../helpers/users";
import {
  buildWebvhGenesisEntry,
  generateWebvhKey,
  submitPrincipalGenesisEntry,
  type BuiltWebvhGenesis,
} from "../../helpers/webvh-api";

import type { ActorId, AppletInstallResponseBody, AppletAuthorityMaterialRequestBody, AppletAuthorityMaterialResponseBody, CapabilityGrantObject } from "../../helpers/generated/spec-wire-objects";

// Each case provisions its own identities and Realm; a failed case must not
// skip the remaining independent admission and replay checks.
test.describe.configure({ mode: "default" });

type SignedPackage = {
  applet_package: Record<string, unknown> & {
    applet_id: string;
    service_id: string;
    controller_principal_id: string;
    namespaces?: {
      handles?: Array<{ pattern: string }>;
    };
    requested_scopes: string[];
    registration_epoch: string;
  };
  package_digest: string;
  signing_did: string;
  service_id_document?: Record<string, unknown>;
  service_id_operation?: BuiltWebvhGenesis;
  bot_actor_operation?: RealmActorIdentity;
  ghost_namespace_token?: string;
  service_signing_private_key?: KeyObject;
};

// Private test bookkeeping combines two independently accepted outcomes.
// It is never an installation wire response.
type AppletRegistration = {
  applet_id: string;
  bot_actor_id: Extract<ActorId, { kind: "realm" }>;
  portal_realm_id: string;
  namespace: string;
  status: string;
  /// `applet_install_response_body.registration_event_ref`: the bare EventId of the
  /// accepted registration (applet-install-operations.schema.json).
  registration_event_ref: string;
  capability_grants: Array<{
    grant_ref: string;
    actions: string[];
  }>;
};

async function createAppletInstallRealm(
  request: APIRequestContext,
  token: string,
  data: Parameters<typeof createRealmApi>[2],
): Promise<string> {
  const realmId = await createRealmApi(request, token, data);
  return realmId;
}

async function revokeAppletRuntime(
  request: APIRequestContext,
  token: string,
  actorId: string,
  appletId: string,
  serviceId: string,
  realmId: string,
  idempotencyKey: string,
  onCommit?: () => Promise<APIResponse>,
): Promise<Record<string, unknown>> {
  const effectiveScope = { kind: "realm" as const, realm_id: realmId };
  const reasonCode = "requested_by_admin";
  const revokeMode = "revoke_runtime_only";
  const base = `${colandBaseUrl()}/_arkret/self/applets/${encodeURIComponent(appletId)}/revoke`;
  const previewUrl = `${base}/preview`;
  const preview = await request.post(previewUrl, {
    headers: {
      ...authHeaders(token, "POST", previewUrl),
      "content-type": "application/json",
    },
    data: canonicalJson({
      service_id: serviceId,
      effective_scope: effectiveScope,
      reason_code: reasonCode,
      revoke_mode: revokeMode,
    }),
  });
  const previewText = await preview.text();
  expect(preview.status(), previewText).toBe(200);
  // applet-integration.md §4b: the preview outcome carries only the canonical
  // plan; the caller computes `revoke_plan_digest = SHA-256(JCS(revoke_plan))`.
  // Every capability intent's `expected_commit_id` is copied byte-for-byte into
  // the caller-signed `CapabilityRevokePayload`, and every managed membership
  // intent gets one caller-signed `ak.member.state` removal.
  const plan = JSON.parse(previewText) as {
    revoke_plan: {
      registration_epoch: string;
      reason_code: string;
      capability_revocations: Array<{
        grant_id: string;
        expected_commit_id: string;
        reason_code: string;
      }>;
      membership_removals: Array<{
        member_id: ActorId;
        membership: "leave" | "remove";
        reason_code: string;
      }>;
    };
  };
  expect(plan).not.toHaveProperty("revoke_plan_digest");
  const revokePlanDigest = `sha256:${sha256CanonicalJson(plan.revoke_plan)}`;
  // The Realm controller's own authority comes from the committed genesis
  // projection, so the revoke cites no authorization source.
  const revokeEvents = plan.revoke_plan.capability_revocations.map((intent) =>
    signedEventEnvelope({
      actorId,
      realmId,
      kind: "ak.capability.revoke",
      scopeRef: effectiveScope,
      payload: {
        grant_id: intent.grant_id,
        expected_commit_id: intent.expected_commit_id,
        reason: intent.reason_code,
      },
    }),
  );
  const membershipEvents = plan.revoke_plan.membership_removals.map((intent) =>
    signedEventEnvelope({
      actorId,
      realmId,
      kind: "ak.member.state",
      scopeRef: effectiveScope,
      payload: {
        member_id: intent.member_id,
        membership: intent.membership,
        reason: intent.reason_code,
      },
    }),
  );
  const capabilityRevokeEvents = await prepareSignedEventBatchSubmissionsApi(
    request,
    token,
    revokeEvents,
    { context: `prepare Applet capability revoke ${appletId}` },
  );
  const membershipStateEvents = await prepareSignedEventBatchSubmissionsApi(
    request,
    token,
    membershipEvents,
    { context: `prepare Applet membership removal ${appletId}` },
  );
  const body = canonicalJson({
    service_id: serviceId,
    revoke_plan_digest: revokePlanDigest,
    effective_scope: effectiveScope,
    reason_code: reasonCode,
    revoke_mode: revokeMode,
    capability_revoke_events: capabilityRevokeEvents,
    membership_state_events: membershipStateEvents,
  });
  const submit = async (): Promise<Record<string, unknown>> => {
    const response = await request.post(base, {
      headers: {
        ...authHeaders(token, "POST", base),
        "content-type": "application/json",
        "Idempotency-Key": idempotencyKey,
      },
      data: body,
    });
    const responseText = await response.text();
    expect(response.status(), responseText).toBe(200);
    const outcome = JSON.parse(responseText) as Record<string, unknown>;
    if (outcome.status === "complete") {
      const refs = outcome.revoked_refs as Array<Record<string, unknown> | string>;
      for (const event of [...revokeEvents, ...membershipEvents]) {
        expect(refs).toEqual(expect.arrayContaining([expect.objectContaining({event_id:event.event_id})]));
      }
      expect(refs.some(ref => typeof ref === "string" && ref.startsWith("ak:"))).toBe(true);
    }
    return outcome;
  };
  const concurrentDelivery = onCommit?.();
  const outcome = await submit();
  if (!concurrentDelivery || outcome.status !== "partially_completed") return outcome;

  // A competing stream Commit can make the candidate unavailable. Resume the
  // durable saga with the exact request after the competing delivery settles.
  const rejections = outcome.rejections as Array<{ reason_code: string }>;
  expect(rejections.length).toBeGreaterThan(0);
  for (const rejection of rejections) {
    expect(rejection.reason_code).toBe("temporarily_unavailable");
  }
  await concurrentDelivery;
  const resumed = await submit();
  expect(resumed.operation_id).toBe(outcome.operation_id);
  expect(resumed.revoke_plan_digest).toBe(outcome.revoke_plan_digest);
  const previousSteps = outcome.steps as Array<Record<string, unknown>>;
  const resumedSteps = resumed.steps as Array<Record<string, unknown>>;
  expect(resumedSteps).toHaveLength(previousSteps.length);
  for (const [index, previous] of previousSteps.entries()) {
    if (previous.submitted_event_id !== undefined) {
      expect(previous).not.toHaveProperty("committed_event_ref");
      expect(resumedSteps[index].committed_event_ref).toMatchObject({
        event_id: previous.submitted_event_id,
      });
    } else if (previous.committed_event_ref !== undefined) {
      expect(resumedSteps[index].committed_event_ref).toEqual(previous.committed_event_ref);
    } else {
      expect(resumedSteps[index].effect_ref).toBe(previous.effect_ref);
    }
  }
  return resumed;
}

function capabilityGrantRefForAction(
  registration: AppletRegistration,
  action: string,
): string {
  const grantRef = registration.capability_grants.find((grant) =>
    grant.actions.includes(action),
  )?.grant_ref;
  expect(grantRef, `capability grant for ${action}`).toMatch(/^ak:grant:/);
  return grantRef!;
}

type ManagedActorId = Extract<ActorId, { kind: "realm" }>;

type RealmActorIdentity = BuiltWebvhGenesis & { control_seed_b64url: string };

async function buildRealmActorIdentity(request: APIRequestContext, baseUrl: string, localId: string): Promise<RealmActorIdentity> {
  const root = generateWebvhKey();
  const next = generateWebvhKey();
  const control = generateWebvhKey();
  const controlSeed = ed25519PrivateKeySeedB64url(control.privateKey);
  const response = await request.post(`${requireMockAppletRegistry()}/inspect/realm-actor-inception`, {
    data: {
      base_url: baseUrl, local_id: localId,
      root_seed_b64url: ed25519PrivateKeySeedB64url(root.privateKey),
      next_root_public_key_multibase: next.multibase,
      control_seed_b64url: controlSeed, version_created_at: canonicalTimestamp(),
    },
  });
  expect(response.status(), "native manager must retain its independent archive key before inception").toBe(200);
  const inception = await response.json() as BuiltWebvhGenesis;
  return {
    ...inception,
    control_seed_b64url: controlSeed,
  };
}

function managedActorId(identity: BuiltWebvhGenesis, realmId: string): ManagedActorId {
  return { kind: "realm", realm_actor_id: {
    realm_id: realmId, principal_id: projectDidToCoreId(identity.did),
  } };
}

function botActorId(signed: SignedPackage, realmId: string): ManagedActorId {
  if (!signed.bot_actor_operation) throw new Error("Bot identity is absent");
  return managedActorId(signed.bot_actor_operation, realmId);
}

/// Issue one terminal child of the installed Service's action grants.
///
/// authz/capabilities.md §2.1 / §8: a Bot or Ghost acts only through an
/// explicit grant naming its own complete ActorId; the install grants name the
/// Applet Service. applet-integration.md §6 / §11 bind the grant to the exact
/// install with `authority_control` + `applet_authority`. The parent executor
/// is Service; the terminal child executor is its own complete RealmActor subject.
async function grantManagedActorActions(request: APIRequestContext, token: string, signed: SignedPackage, realmId: string, actorId: ManagedActorId, actions: string[]): Promise<string> {
  const effectiveScope = {kind:"realm" as const, realm_id:realmId};
  const service = serviceActorId(signed.applet_package.service_id);
  const history = await queryRealmEventsApi(request,token,realmId);
  // The administrator's history identifies fixture grant IDs only. The Service
  // obtains accepted source material through its own signed dependency read.
  const parentIds = [...new Set(actions.map(action=> {
    const parent=(history.events as Array<Record<string,unknown>>).find(event=> {
      const grant=(event.payload as {grant?:CapabilityGrantObject})?.grant;
      return event.kind==="ak.capability.grant" && grant && canonicalJson(grant.subject)===canonicalJson(service) && grant.actions.includes(action);
    });
    if(!parent) throw new Error(`Missing Service parent grant for ${action}`);
    return retypeEventDerivedId(String(parent.event_id), "grant");
  }))];
  const materialUrl = `${colandBaseUrl()}/_arkret/self/applets/${encodeURIComponent(signed.applet_package.applet_id)}/authority/material`;
  // This live scenario exercises one real parent; multi-parent admission is guarded.
  expect(parentIds).toHaveLength(1);
  const materialRequest: AppletAuthorityMaterialRequestBody = {effective_scope:effectiveScope, grant_ids:parentIds};
  const materialResponse = await request.post(materialUrl, {
    headers: signedAppletTransactionHeaders({body:materialRequest, targetUri:materialUrl, sourceServiceId:signed.applet_package.service_id, destinationServiceId:colandServiceId(), idempotencyKey:typedId("operation"), keyId:appletProducerKeyRef(signed), signingKey:signed.service_signing_private_key}),
    data: canonicalJson(materialRequest),
  });
  expect(materialResponse.status(), await materialResponse.text()).toBe(200);
  const material = await materialResponse.json() as AppletAuthorityMaterialResponseBody;
  // SDK carrier validation includes the original producer's required Device
  // evidence. Shape/cut validation does not claim signer crypto verification.
  expect(cotestWire("validate-applet-authority-material",material)).toEqual({valid:true});
  expect(material.applet_id).toBe(signed.applet_package.applet_id);
  expect(material.effective_scope).toEqual(effectiveScope);
  expect(material.registration.event.scope_ref).toEqual(effectiveScope);
  expect(material.grant_events).toHaveLength(parentIds.length);
  expect(material.current_states).toHaveLength(parentIds.length);
  for (const current of material.current_states) {
    expect(current.status).toBe("present");
    expect(current.realm_id).toBe(realmId);
    expect(uint64Value(current.governance_generation)).toBeGreaterThanOrEqual(0n);
    expect(current.effective_stream_head.stream_ref).toEqual(effectiveScope);
    expect(current.current_state.source_stream_ref).toEqual(effectiveScope);
    expect(current.current_state.selector.kind).toBe("capability_grant");
    expect(current.current_state.revision.stream_position).toBeLessThanOrEqual(current.effective_stream_head.stream_position);
  }
  const parents = material.grant_events.map(({event,commit})=> {
    expect(event.scope_ref).toEqual(effectiveScope);
    expect(commit.event_ref).toBe(event.event_id);
    expect(parentIds).toContain(retypeEventDerivedId(event.event_id,"grant"));
    return event as Record<string,unknown>;
  });
  const expiries=parents.flatMap(parent=> ((parent.payload as {grant:CapabilityGrantObject}).grant.constraints ?? []).flatMap(c=>c.constraint_kind==="temporal" && "expires_at" in c && typeof c.expires_at==="string" ? [c.expires_at] : []));
  const createdAt=canonicalTimestamp();
  const grant: Pick<CapabilityGrantObject,"schema"|"realm_id"|"issuer_id"|"subject"|"actions"|"resources"|"constraints"|"issued_at"|"issuer_authority_refs">={
    schema:"ak.schema.capability.v1",realm_id:realmId,issuer_id:service,subject:actorId,actions,resources:[effectiveScope],issued_at:createdAt,
    issuer_authority_refs:[...new Set(parents.map(event=>retypeEventDerivedId(String(event.event_id),"grant")))].map(grant_id=>({kind:"grant" as const,grant_id})),
    constraints:[
      {constraint_kind:"authority_control",effect:"allow",evaluation_class:"grant_local",max_authority_depth:0,authority_regrant_allowed:false},
      {constraint_kind:"authority_control",constraint_subkind:"applet_authority",effect:"allow",evaluation_class:"grant_local",applet_id:signed.applet_package.applet_id,executed_by:actorId,registration_epoch:signed.applet_package.registration_epoch},
      ...(expiries.length ? [{constraint_kind:"temporal" as const,constraint_subkind:"window" as const,effect:"allow" as const,evaluation_class:"stateless" as const,not_before:createdAt,expires_at:expiries.sort()[0]}] : []),
    ],
  };
  const unsigned={actor_id:service,realm_id:realmId,kind:"ak.capability.grant",created_at:canonicalEventTimestamp(),scope_ref:effectiveScope,applet_id:signed.applet_package.applet_id,authorization_ref:parentIds[0],payload:{grant}};
  const event={...unsigned,event_id:sdkEventDerivedIds(unsigned).event_id};
  const signedEvent={...event,producer_proof:appletEventProof(appletProducerKeyRef(signed),event,signed.service_signing_private_key)};
  const outcome=await deliverAppletEvents(request,signed,[signedEvent],typedId("operation"));
  expect(outcome.status,JSON.stringify(outcome.rejections??[])).toBe("accepted");
  return retypeEventDerivedId(String(event.event_id),"grant");
}

/// Deliberately invalid Service proxy: a child naming the RealmActor cannot
/// authorize its Service producer. Used only to verify zero-write rejection.
function serviceProxyManagedActorEvent(args: {
  signed: SignedPackage;
  realmId: string;
  actorId: ManagedActorId;
  authorizationRef: string;
  kind: string;
  payload: Record<string, unknown>;
}): Record<string, unknown> {
  const unidentified = {
    kind: args.kind,
    realm_id: args.realmId,
    scope_ref: { kind: "realm", realm_id: args.realmId },
    actor_id: args.actorId,
    executed_by: serviceActorId(args.signed.applet_package.service_id),
    authorization_ref: args.authorizationRef,
    applet_id: args.signed.applet_package.applet_id,
    created_at: canonicalEventTimestamp(),
    payload: args.payload,
  };
  const event = {
    ...unidentified,
    event_id: sdkEventDerivedIds(unidentified).event_id,
  };
  return {
    ...event,
    producer_proof: appletEventProof(
      appletProducerKeyRef(args.signed),
      event,
      args.signed.service_signing_private_key,
    ),
  };
}

function appletProducerKeyRef(signed: SignedPackage): string {
  return String(
    (signed.applet_package.webhook_signature_policy as Record<string, unknown>).key_ref,
  );
}

/// Deliver Applet-carried Events through the inbound transaction rail with the
/// Service's per-delivery RFC 9421 signature (applet-integration.md §7.3.1).
async function rawDeliverAppletEvents(
  request: APIRequestContext,
  signed: SignedPackage,
  events: Array<Record<string, unknown>>,
  idempotencyKey: string,
): Promise<APIResponse> {
  const targetUri = `${colandBaseUrl()}/_arkret/edge/applet/transactions`;
  const body = {
    applet_id: signed.applet_package.applet_id,
    source_id: signed.applet_package.service_id,
    events,
  };
  return request.post(targetUri, {
    headers: signedAppletTransactionHeaders({
      body,
      targetUri,
      sourceServiceId: signed.applet_package.service_id,
      keyId: appletProducerKeyRef(signed),
      destinationServiceId: colandServiceId(),
      idempotencyKey,
      signingKey: signed.service_signing_private_key,
    }),
    data: canonicalJson(body),
  });
}

async function deliverAppletEvents(
  request: APIRequestContext,
  signed: SignedPackage,
  events: Array<Record<string, unknown>>,
  idempotencyKey: string,
): Promise<{
  status: "accepted" | "partial" | "rejected";
  rejections?: Array<Record<string, unknown>>;
  committed_event_refs?: Array<Record<string, unknown>>;
}> {
  const response = await rawDeliverAppletEvents(
    request,
    signed,
    events,
    idempotencyKey,
  );
  const responseText = await response.text();
  expect(response.status(), responseText).toBe(200);
  return JSON.parse(responseText);
}

async function submitManagedActorCreation(
  request: APIRequestContext, signed: SignedPackage,
  event: Record<string,unknown>, idempotencyKey: string,
): Promise<Record<string,unknown>> {
  const targetUri=`${colandBaseUrl()}/_arkret/self/events`;
  const body={event};
  const response=await request.post(targetUri,{
    headers:signedAppletTransactionHeaders({body,targetUri,
      sourceServiceId:signed.applet_package.service_id,destinationServiceId:colandServiceId(),
      idempotencyKey,keyId:appletProducerKeyRef(signed),signingKey:signed.service_signing_private_key}),
    data:canonicalJson(body),
  });
  const text=await response.text();
  expect(response.status(),text).toBe(200);
  const outcome=JSON.parse(text);
  expect(["committed","duplicate"],text).toContain(outcome.status);
  expect(outcome.commit).toMatchObject({event_ref:event.event_id,realm_id:event.realm_id,stream_ref:event.scope_ref});
  return outcome.commit;
}

/// The Account-only Invite carrier is inapplicable to Realm actors. Exercise
/// the same producer boundary with an actual RealmActor membership candidate.
async function rejectServiceProxyMembership(args: {
  request: APIRequestContext; token: string; signed: SignedPackage;
  realmId: string; actorId: ManagedActorId; authorizationRef: string;
  idempotencyKey: string;
}): Promise<Record<string, unknown>> {
  const before = await queryRealmEventsApi(args.request,args.token,args.realmId);
  const event = serviceProxyManagedActorEvent({
    signed:args.signed,realmId:args.realmId,actorId:args.actorId,
    authorizationRef:args.authorizationRef,kind:"ak.member.state",
    payload:{realm_id:args.realmId,member_id:args.actorId,membership:"join"},
  });
  const response = await rawDeliverAppletEvents(args.request,args.signed,[event],args.idempotencyKey);
  await expectAppletTransactionProblem(response, "failed_precondition");
  expect(await queryRealmEventsApi(args.request,args.token,args.realmId)).toEqual(before);
  return event;
}

async function expectAppletTransactionProblem(
  response: APIResponse,
  code: "failed_precondition" | "duplicate_conflict" | "capability_denied",
) {
  expect(response.status()).toBe(code === "capability_denied" ? 403 : 409);
  const problem = await response.json();
  expect(wireErrCode(problem)).toBe(code);
  expect(problem).not.toHaveProperty("committed_event_refs");
}

test.describe("applet bridge", () => {
  test("AC browser installation and revoke retain exact originals after lost receipts and isolate Realms", async ({ browser, request }, testInfo) => {
    test.setTimeout(480_000);
    const stamp = typedId("operation").split(":").at(-1)!;
    const flow = await openDpopUserPage(browser, request, `ac-browser-${stamp}`);
    expect(flow, "authenticated native browser is required").toBeDefined();
    const { page: client, user } = flow!;
    try {
      const token = await issueUserSession(request, user);
      const realm = await client.createRealm({ title: `AC ${stamp}`, discoverability: "listed", historyAccess: "since_join", mlsActivated: false });
      const otherRealm = await client.createRealm({ title: `AC other ${stamp}`, discoverability: "listed", historyAccess: "since_join", mlsActivated: false });
      const signed = await signPackage(request, requireMockAppletRegistry(), { package_id: `package:ac:${stamp}`, namespace: `ac.${stamp}`, capabilities: ["ak.applet.bridge_error", "ak.applet.bot.provision"] });
      await publishAppletServiceIdDocument(request, signed);
      const authoring = await prepareAppletInstallAuthoringBasis(request, token, signed, realm, { kind: "realm", realm_id: realm });
      await client.gotoTimelineRealm(realm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const panel = client.page.locator(".applets-panel");
      await expect(client.page.locator(".connection-status .sync-cursor")).toContainText("ak:cursor:", { timeout: 90_000 });
      await panel.locator(".applet-install-button").click();
      const manifestInput = panel.locator(".applet-install-manifest-input").locator("textarea,input");
      const tampered = { ...signed.applet_package, rate_limited: !signed.applet_package.rate_limited };
      await manifestInput.fill(canonicalJson({ applet_package: tampered, authoring_request_basis: authoring.basis }));
      await expect(panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox")).not.toBeChecked();
      await panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox").check();
      await expect(panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox")).toBeChecked();
      await panel.locator(".applet-install-verify-button").click();
      await expect(panel.locator(".applet-install-status")).toContainText(/failed|失败|invalid|无效/i, { timeout: 60_000 });
      await expect(panel.locator(".applet-install-confirm-button")).toBeDisabled();
      await expect(panel.locator(".applet-audit-record")).toHaveCount(0);
      await manifestInput.fill(canonicalJson({ applet_package: signed.applet_package, authoring_request_basis: authoring.basis }));
      await expect(panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox")).not.toBeChecked();
      await panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox").check();
      await expect(panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox")).toBeChecked();
      await panel.locator(".applet-install-verify-button").click();
      await expect.poll(async () => await panel.locator(".applet-install-confirm-button").isEnabled()
        ? "enabled" : await panel.locator(".applet-install-status").innerText(),
      { timeout: 60_000 }).toBe("enabled");
      const installPath = "/_arkret/self/applets/install";
      let installOriginal: unknown;
      let installOriginalBytes: string | null | undefined;
      let installKey: string | undefined;
      let acceptedInstallOriginal: unknown;
      let installReceiptLost = false;
      await client.page.route(url => url.pathname === installPath, async route => {
        installOriginal = route.request().postDataJSON();
        installOriginalBytes = route.request().postData();
        installKey = route.request().headers()["idempotency-key"];
        const accepted = await route.fetch();
        expect(accepted.status(), await accepted.text()).toBe(201);
        acceptedInstallOriginal = await accepted.json();
        await route.abort("connectionfailed");
        installReceiptLost = true;
      }, { times: 1 });
      await panel.locator(".applet-install-confirm-button").click();
      await expect(panel.locator(".applet-audit-record")).toHaveCount(1, { timeout: 60_000 });
      await expect.poll(() => installReceiptLost, { timeout: 60_000 }).toBe(true);
      await client.page.reload({ waitUntil: "domcontentloaded" });
      await client.gotoTimelineRealm(realm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const installRecovered = client.page.waitForResponse(response => new URL(response.url()).pathname === installPath && response.request().method() === "POST");
      await panel.locator(".applet-audit-resume").click();
      const installResponse = await installRecovered;
      expect(installResponse.request().postDataJSON()).toEqual(installOriginal);
      expect(installResponse.request().postData()).toBe(installOriginalBytes);
      expect(installResponse.request().headers()["idempotency-key"]).toBe(installKey);
      expect(installResponse.status(), await installResponse.text()).toBe(200);
      const installed = await installResponse.json();
      expect(installed).toEqual(acceptedInstallOriginal);
      expect(installed.widget_policy_ref).toBeNull();
      expect(installed.effective_status).toBe("partially_installed");
      expect(installed.capability_grant_refs).toHaveLength(1);
      await expect(panel.locator(".applet-audit-resume")).toHaveCount(0);
      await panel.locator(".applet-audit-refresh").click();
      await expect(panel.locator(".applet-audit-record")).toContainText(installed.registration_event_ref, { timeout: 60_000 });
      for (const grant of installed.capability_grant_refs) await expect(panel.locator(".applet-audit-record")).toContainText(grant);
      await expect(panel.locator(".applet-audit-record")).toContainText("ak.applet.bot.provision");
      await expect(panel.locator(".applet-audit-record")).toContainText("partially_installed");
      await expect(panel.locator(".applet-audit-record")).toContainText("active", { timeout: 60_000 });
      await expect(panel.locator(".applet-audit-line").filter({ hasText: /Bot \/ Ghost manager binding|Bot／Ghost 管理绑定/ })).toContainText(/Unconfirmed|不可确认/);
      await client.gotoTimelineRealm(otherRealm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      await expect(panel.locator(".applet-audit-record")).toHaveCount(0);
      await client.gotoTimelineRealm(realm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      await expect(panel.locator(".applet-row")).toHaveCount(1, { timeout: 60_000 });
      await panel.locator(".applet-uninstall-button").click();
      await expect(panel.locator(".applet-audit-record")).toHaveCount(2, { timeout: 60_000 });
      const revokePath = `/_arkret/self/applets/${signed.applet_package.applet_id}/revoke`;
      let revokeOriginal: unknown;
      let revokeOriginalBytes: string | null | undefined;
      let revokeKey: string | undefined;
      let acceptedRevokeOriginal: unknown;
      let revokeReceiptLost = false;
      await client.page.route(url => decodeURIComponent(url.pathname) === revokePath, async route => {
        revokeOriginal = route.request().postDataJSON();
        revokeOriginalBytes = route.request().postData();
        revokeKey = route.request().headers()["idempotency-key"];
        const accepted = await route.fetch();
        expect(accepted.status(), await accepted.text()).toBe(200);
        acceptedRevokeOriginal = await accepted.json();
        expect((acceptedRevokeOriginal as Record<string, unknown>).status).toBe("complete");
        await route.abort("connectionfailed");
        revokeReceiptLost = true;
      }, { times: 1 });
      await panel.locator(".applet-audit-resume").click();
      await expect.poll(() => revokeReceiptLost, { timeout: 60_000 }).toBe(true);
      await client.page.reload({ waitUntil: "domcontentloaded" });
      await client.gotoTimelineRealm(realm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const recovered = client.page.waitForResponse(response => decodeURIComponent(new URL(response.url()).pathname) === revokePath && response.request().method() === "POST");
      await panel.locator(".applet-audit-resume").click();
      const revokeResponse = await recovered;
      expect(revokeResponse.request().postDataJSON()).toEqual(revokeOriginal);
      expect(revokeResponse.request().postData()).toBe(revokeOriginalBytes);
      expect(revokeResponse.request().headers()["idempotency-key"]).toBe(revokeKey);
      expect(revokeResponse.status(), await revokeResponse.text()).toBe(200);
      const revoked = await revokeResponse.json();
      expect(revoked).toEqual(acceptedRevokeOriginal);
      expect(revoked.status).toBe("complete");
      await expect(panel.locator(".applet-audit-resume")).toHaveCount(0);
      await panel.locator(".applet-audit-refresh").first().click();
      await expect(panel.locator(".applet-audit-record").first()).toContainText("revoked", { timeout: 60_000 });
      await client.page.screenshot({ path: testInfo.outputPath("applet-audit-recovered.png"), fullPage: true });
      await testInfo.attach("exact-request-recovery", { body: JSON.stringify({ realm, otherRealm, applet_id: installed.applet_id, service_id: installed.service_id, requested_scopes: signed.applet_package.requested_scopes, approved_actions: ["ak.applet.bridge_error"], registration_event_ref: installed.registration_event_ref, capability_grant_refs: installed.capability_grant_refs, operation_id: revoked.operation_id, revoke_key: revokeKey, revoked_refs: revoked.revoked_refs }, null, 2), contentType: "application/json" });

      const actorRealm = await client.createRealm({ title: `AC actors ${stamp}`, discoverability: "listed", historyAccess: "since_join", mlsActivated: false });
      const actorSigned = await signPackage(request, requireMockAppletRegistry(), {
        package_id: `package:ac-actors:${stamp}`, namespace: `ac.actors.${stamp}`,
        capabilities: ["ak.applet.bot.provision", "ak.applet.ghost.provision"],
      });
      const actorRegistration = await installApplet(request, token, actorSigned, actorRealm, `ac-actors-${stamp}`, { exerciseAuthoringKats: false });
      const externalUser = { id: `ac-ghost-${stamp}`, display_name: "AC Ghost" };
      const ghostBuilt = await buildRealmActorIdentity(request, colandBaseUrl(), `ac-ghost-${stamp}`);
      const ghostCreation = await buildGhostManagedActorCreation({
        request, token, signed: actorSigned, registration: actorRegistration, realmId: actorRealm,
        ghostBuilt, externalUser, registrationRef: actorRegistration.registration_event_ref,
      });
      const ghostResponse = await request.post(`${requireMockAppletRegistry()}/external-event`, {
        headers: authHeaders(token, "POST", `${requireMockAppletRegistry()}/external-event`),
        data: { coland_base_url: colandBaseUrl(), destination_id: colandServiceId(), applet_id: actorRegistration.applet_id,
          realm_id: actorRealm, external_user: externalUser, ghost_creation: ghostCreation, payload: { kind: "provision" } },
      });
      expect(ghostResponse.status(), await ghostResponse.text()).toBe(200);
      const ghostOutcome = await ghostResponse.json();
      expect(ghostOutcome.ghost_actor_id).toEqual(managedActorId(ghostBuilt, actorRealm));
      await client.gotoTimelineRealm(actorRealm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const actorRecord = panel.locator(".applet-audit-record").filter({ hasText: actorRegistration.applet_id });
      await expect(actorRecord).toHaveCount(1, { timeout: 60_000 });
      await actorRecord.locator(".applet-audit-refresh").click();
      await expect(actorRecord.locator(".applet-audit-line").filter({ hasText: /Bot \/ Ghost manager binding|Bot／Ghost 管理绑定/ })).toContainText(/Unconfirmed|不可确认/);
      const probePrivateMaterial = async (expectedStatus: number) => {
        const url = `${colandBaseUrl()}/_arkret/self/realm-actors/material`;
        const body = { purpose: "current", actor_id: actorRegistration.bot_actor_id,
          request_nonce: randomBytes(32).toString("base64url"),
          selectors: [{ kind: "realm_actor_manager", actor_id: actorRegistration.bot_actor_id }] };
        const response = await request.post(url, { headers: { ...authHeaders(token, "POST", url), "content-type": "application/json" }, data: canonicalJson(body) });
        expect(response.status(), await response.text()).toBe(expectedStatus);
        const outcome = await response.json();
        if (expectedStatus === 200) {
          expect(outcome.request_nonce).toBe(body.request_nonce);
          expect(outcome.requester_actor_id).toEqual(accountActorId(user.id));
          expect(outcome.actor_id).toEqual(actorRegistration.bot_actor_id);
        } else expect(outcome).not.toHaveProperty("material");
      };
      await probePrivateMaterial(404);
      await discoverRealmAuthorityRootRef(request, token, actorRealm);
      const auditRoot = realmAuthorityRootRef(undefined, actorRealm);
      expect(auditRoot).toBeDefined();
      const auditIssuedAt = canonicalTimestamp();
      const auditGrant: Pick<CapabilityGrantObject, "schema" | "realm_id" | "issuer_id" | "subject" | "actions" | "resources" | "constraints" | "issued_at" | "issuer_authority_refs"> = {
        schema: "ak.schema.capability.v1", realm_id: actorRealm,
        issuer_id: accountActorId(user.id), subject: accountActorId(user.id),
        actions: ["ak.realm.actor.audit"],
        resources: [actorRegistration.bot_actor_id, managedActorId(ghostBuilt, actorRealm)].map(actor_id => ({ kind: "realm_actor" as const, actor_id })),
        constraints: [], issued_at: auditIssuedAt,
        issuer_authority_refs: [{ kind: "realm_root", realm_id: actorRealm, authority_event_ref: auditRoot!, authority_generation: "0" }],
      };
      const auditGrantEvent = signedEventEnvelope({ actorId: user.id, realmId: actorRealm, kind: "ak.capability.grant", createdAt: auditIssuedAt, payload: { grant: auditGrant } });
      const auditGrantOutcome = await submitSignedEventApi(request, token, auditGrantEvent);
      const auditGrantCommit = auditGrantOutcome.commit as Record<string, unknown>;
      expect(typeof auditGrantCommit.commit_id).toBe("string");
      await probePrivateMaterial(200);
      const botPrincipal = actorRegistration.bot_actor_id.realm_actor_id.principal_id;
      const ghostPrincipal = managedActorId(ghostBuilt, actorRealm).realm_actor_id.principal_id;
      await expect.poll(async () => {
        const text = await actorRecord.innerText();
        if (text.includes(botPrincipal) && text.includes(ghostPrincipal) && text.includes(actorRegistration.registration_event_ref)) return true;
        const refresh = actorRecord.locator(".applet-audit-refresh");
        if (await refresh.isEnabled()) await refresh.click();
        return false;
      }, { timeout: 90_000, intervals: [1_000, 2_000] }).toBe(true);
      const roles = actorRecord.locator(".applet-audit-line").filter({ hasText: /Actor registration basis|主体注册依据/ });
      await expect(roles).toHaveCount(2);
      await expect(roles.filter({ hasText: / · bot · / })).toHaveCount(1);
      await expect(roles.filter({ hasText: / · ghost · / })).toHaveCount(1);
      const gates = actorRecord.locator(".applet-audit-line").filter({ hasText: /Actor status gate|主体状态门/ });
      await expect(gates).toHaveCount(4);
      await expect(gates).toContainText(["active", "active", "active", "active"]);
      await client.page.screenshot({ path: testInfo.outputPath("applet-audit-actors.png"), fullPage: true });
      await testInfo.attach("accepted-realm-actor-audit", { body: JSON.stringify({ realm_id: actorRealm, applet_id: actorRegistration.applet_id,
        service_id: actorSigned.applet_package.service_id, registration_event_ref: actorRegistration.registration_event_ref,
        audit_grant_ref: retypeEventDerivedId(String(auditGrantEvent.event_id), "grant"),
        bot_actor_id: actorRegistration.bot_actor_id, ghost_actor_id: ghostOutcome.ghost_actor_id, creation_ref: ghostOutcome.creation_ref }, null, 2), contentType: "application/json" });
      await submitSignedEventApi(request, token, signedEventEnvelope({ actorId: user.id, realmId: actorRealm, kind: "ak.capability.revoke",
        payload: { grant_id: retypeEventDerivedId(String(auditGrantEvent.event_id), "grant"),
          expected_commit_id: auditGrantCommit.commit_id, reason: "requested_by_admin" } }));
      await probePrivateMaterial(404);
      await expect(actorRecord.locator(".applet-audit-refresh")).toBeEnabled();
      await actorRecord.locator(".applet-audit-refresh").click();
      await expect(actorRecord.locator(".applet-audit-refresh")).toBeEnabled();
      await expect(roles).toHaveCount(0, { timeout: 60_000 });
      await expect(gates).toHaveCount(0);
      await expect(actorRecord.locator(".applet-audit-line")
        .filter({ hasText: /Bot \/ Ghost manager binding|Bot／Ghost 管理绑定|Current state and originals|当前状态与原件/ })
        .filter({ hasText: /Unconfirmed|不可确认/ })).toHaveCount(1);
      await client.page.screenshot({ path: testInfo.outputPath("applet-audit-actors-revoked.png"), fullPage: true });
    } finally { await client.close(); }
  });
  test("configuration preserves its exact intent across a browser reload when the Applet is unavailable", async ({ browser, request }) => {
    test.setTimeout(300_000);
    const stamp = typedId("operation").split(":").at(-1)!;
    const flow = await openDpopUserPage(browser, request, `applet-config-${stamp}`);
    expect(flow, "the joint stack must provide an authenticated browser").toBeDefined();
    const { page: client, user } = flow!;
    try {
      const token = await issueUserSession(request, user);
      const realmId = await client.createRealm({ title: `configuration ${stamp}`, discoverability: "listed", historyAccess: "since_join", mlsActivated: false });
      // This package deliberately has no configuration endpoint. A real Station
      // rejection must leave the browser's original intent recoverable.
      const signed = await signPackage(request, requireMockAppletRegistry(), { package_id: `package:configuration:${stamp}`, namespace: `configuration.${stamp}`, capabilities: ["ak.applet.bot.provision"] });
      const installed = await rawInstallApplet(request, token, signed, realmId, `configuration-${stamp}`, undefined, { exerciseAuthoringKats: false });
      expect(installed.response.status(), await installed.response.text()).toBe(201);
      await client.gotoTimelineRealm(realmId);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const row = client.page.locator(".applet-row");
      await expect(row).toHaveCount(1);
      await expect(row).toBeVisible({ timeout: 60_000 });
      const name = row.locator(".applet-bot-name").locator("input, textarea");
      const create = row.locator(".applet-create-bot");
      await expect(create).toBeEnabled({ timeout: 30_000 });
      await name.fill(`Durable Bot ${stamp}`);
      const cursor = client.page.locator(".connection-status .sync-cursor");
      await expect(cursor).toContainText("ak:cursor:", { timeout: 90_000 });
      const previousCursor = await cursor.textContent();
      await resolveDefaultStrandId(request, token, realmId, { authorityRootController: user.id });
      await sendMessageApi(request, token, realmId, `configuration background frame ${stamp}`);
      await expect(cursor).not.toHaveText(previousCursor!, { timeout: 90_000 });
      await expect(name).toHaveValue(`Durable Bot ${stamp}`);
      const before = await queryRealmEventsApi(request, token, realmId);
      const endpoint = `/_arkret/self/applets/${signed.applet_package.applet_id}/configuration`;
      const responseForClick = async (testId: string) => {
        const received = client.page.waitForResponse(response => decodeURIComponent(new URL(response.url()).pathname) === endpoint && response.request().method() === "POST");
        await row.locator('[class~="' + testId + '"]').click();
        const response = await received;
        expect(response.status(), await response.text()).toBe(403);
        expect(wireErrCode(await response.json())).toBe("capability_denied");
        await expect(row.locator(".applet-configuration-status")).not.toBeEmpty();
        return response.request().postDataJSON();
      };
      const original = await responseForClick("applet-create-bot");
      expect(original.command).toBe("configure");
      expect(original.intent).toMatchObject({ service_id: signed.applet_package.service_id, effective_scope: { kind: "realm", realm_id: realmId }, selection: { kind: "new_bot", display_name: `Durable Bot ${stamp}` } });
      expect(original.intent.request_id).toMatch(/^ak:request:/);
      await expect(create).toBeDisabled();
      await client.page.reload({ waitUntil: "domcontentloaded" });
      await client.gotoTimelineRealm(realmId);
      await client.gotoAppPanel("/applets", ".applets-panel");
      await expect(name).toHaveValue(`Durable Bot ${stamp}`, { timeout: 30_000 });
      await expect(name).toBeDisabled();
      await expect(create).toBeDisabled();
      const recovered = await responseForClick("applets.configure_recover");
      expect(recovered).toEqual({ ...original, command: "recover" });
      const replayed = await responseForClick("applets.configure_retry");
      expect(replayed).toEqual(original);
      await expect(create).toBeDisabled();
      expect(await queryRealmEventsApi(request, token, realmId)).toEqual(before);
    } finally {
      await client.close();
    }
  });

  test("Service installation creates zero Bots and permits two independent Bot provisions", async ({request}) => {
    test.setTimeout(300_000);
    const stamp = typedId("operation").split(":").at(-1)!;
    const user = uniqueUser(`applet-multiple-bots-${stamp}`);
    await ensureRegistered(request, user);
    const token = await issueUserSession(request, user);
    const realmId = await createAppletInstallRealm(request,token,{title:`multiple Bots ${stamp}`, discoverability:"listed",history_access:"since_join"});
    const signed = await signPackage(request,requireMockAppletRegistry(),{package_id:`package:multiple-bots:${stamp}`,namespace:`multiple.bots.${stamp}`,capabilities:["ak.applet.bot.provision"]});
    const installed = await rawInstallApplet(request,token,signed,realmId,`service-only-${stamp}`,undefined,{exerciseAuthoringKats:false});
    expect(installed.response.status(),await installed.response.text()).toBe(201);
    const installation = await installed.response.json();
    for (const field of ["bot_actor_id","managed_actor_provision_ref","principal_control_realm_id","profile_event_ref","accountability_grant_ref"]) expect(installation).not.toHaveProperty(field);
    const beforeBots = await queryRealmEventsApi(request,token,realmId);
    expect((beforeBots.events as Array<Record<string,unknown>>).some(event=>event.kind==="ak.realm.actor.create")).toBe(false);
    const first = await provisionAppletBot(request,signed,realmId,`first-${stamp}`,{exerciseAuthoringKats:false});
    const secondIdentity = await buildRealmActorIdentity(request,colandBaseUrl(),`applet-bot-second-${stamp}`);
    const second = await provisionAppletBot(request,signed,realmId,`second-${stamp}`,{exerciseAuthoringKats:false,botOperation:secondIdentity});
    expect(first.bot_actor_id).not.toEqual(second.bot_actor_id);
    expect(first.creation_ref).not.toEqual(second.creation_ref);
    for (const outcome of [first,second]) {
      expect(outcome.creation_ref).toMatchObject({stream_ref:{kind:"realm_control",realm_id:realmId}});
      for (const field of ["principal_control_realm_id","profile_event_ref","accountability_grant_ref","device_id"])
        expect(outcome).not.toHaveProperty(field);
    }
    const afterBots = await queryRealmEventsApi(request,token,realmId);
    expect(afterBots).toEqual(beforeBots);

  });

  test("applet installs and provisions Bot and Ghost; Service child grants cannot authorize RealmActor impersonation", async ({
    browser,
    request,
  }) => {
    test.setTimeout(300_000);
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const aliceFlow = await openDpopUserPage(
      browser,
      request,
      `applet-alice-${stamp}`,
    );
    if (!aliceFlow) {
      assertJointStackNotRequired("applet bridge UI setup");
      test.skip(true, "joint stack is not available");
      return;
    }
    const { page: alicePage, user: alice } = aliceFlow;
    const aliceToken = await issueUserSession(request, alice);

    try {
      const signed = await signPackage(request, registryBase, {
        package_id: `package:bridge:demo-${stamp}`,
        namespace: `bridge.demo.${stamp}`,
        display_name: "Demo Bridge Applet",
        capabilities: ["ak.message.create", "ak.applet.ghost.provision"],
      });
      expect(signed.applet_package.claimed_profiles).toEqual([
        "ak.profile.applet_bridge.v1",
        "ak.profile.applet_service.v1",
      ]);
      const realmId = await alicePage.createRealm({
        title: `applet-bridge Demo Space ${stamp}`,
        discoverability: "listed",
        historyAccess: "since_join",
        mlsActivated: false,
      });
      await publishAppletServiceIdDocument(request, signed);
      const preInstallMembership = signedEventEnvelope({
        actorId: alice.id,
        realmId,
        kind: "ak.member.state",
        appletId: signed.applet_package.applet_id,
        // `applet_id` requires `authorization_ref` on the wire
        // (event-envelope.schema.json allOf), so the Event cannot be authored
        // without one at all. Nothing has been installed yet, so this names a
        // grant that resolves to no active registration. The Service producer
        // guard rejects this human-authored Applet Event before installation.
        authorizationRef: typedId("grant"),
        payload: {
          realm_id: realmId,
          member_id: botActorId(signed,realmId),
          membership: "join",
        },
      });
      const preInstallSubmit = await rawSubmitSignedEventApi(
        request,
        aliceToken,
        preInstallMembership,
      );
      expect(preInstallSubmit.status()).not.toBe(200);
      const preInstallBody = await preInstallSubmit.json();
      expect(wireErrCode(preInstallBody), JSON.stringify(preInstallBody)).toBe(
        "failed_precondition",
      );
      const registration = await installApplet(
        request,
        aliceToken,
        signed,
        realmId,
        `register-${stamp}`,
        { exerciseAuthoringKats: false },
      );
      expect(registration.status).toBe("installed");
      expect(registration.bot_actor_id).toEqual(botActorId(signed,realmId));
      expect(registration.portal_realm_id).toBe(realmId);
      const messageGrantRef = capabilityGrantRefForAction(
        registration,
        "ak.message.create",
      );
      const provisionGrantRef = capabilityGrantRefForAction(
        registration,
        "ak.applet.ghost.provision",
      );
      // Installation alone authorizes no Bot membership write: an
      // Applet-carried Event must cite an active grant of the Bot itself, and
      // the registration Event is not one (applet-integration.md §8, §11).
      const registrationOnlyJoin = serviceProxyManagedActorEvent({
        signed,
        realmId,
        actorId: registration.bot_actor_id,
        authorizationRef: registration.registration_event_ref,
        kind: "ak.member.state",
        payload: {
          realm_id: realmId,
          member_id: registration.bot_actor_id,
          membership: "join",
        },
      });
      const registrationOnlyResponse = await rawDeliverAppletEvents(
        request,
        signed,
        [registrationOnlyJoin],
        `bot-registration-only-join-${stamp}`,
      );
      await expectAppletTransactionProblem(registrationOnlyResponse, "failed_precondition");

      // Real Service-signed terminal creation succeeds. It grants the Bot,
      // so it cannot authorize the Service writing the Bot's membership.
      const botGrantRef = await grantManagedActorActions(
        request,
        aliceToken,
        signed,
        realmId,
        registration.bot_actor_id,
        ["ak.message.create"],
      );
      const botAcceptance = await rejectServiceProxyMembership({
        request,
        token: aliceToken,
        signed,
        realmId,
        actorId: registration.bot_actor_id,
        authorizationRef: botGrantRef,
        idempotencyKey: `bot-join-${stamp}`,
      });
      const membershipTimeline = await queryRealmEventsApi(
        request,
        aliceToken,
        realmId,
      );
      const membershipEvents = (membershipTimeline.events ?? []) as Array<
        Record<string, unknown>
      >;
      expect(
        membershipEvents.some(
          (event) =>
            event.event_id === registrationOnlyJoin.event_id,
        ),
      ).toBe(false);
      expect(
        membershipEvents.some(
          (event) =>
            event.kind === "ak.member.state" &&
            event.event_id === botAcceptance.event_id &&
            canonicalJson(event.actor_id) === canonicalJson(registration.bot_actor_id) &&
            canonicalJson(event.executed_by) ===
              canonicalJson(serviceActorId(signed.applet_package.service_id)),
        ),
      ).toBe(false);

      const externalUser = { id: "ext-user-X", display_name: "External X" };
      if (!signed.ghost_namespace_token) {
        throw new Error(
          "signed Applet package is missing its Ghost namespace token",
        );
      }
      const ghostBuilt = await buildRealmActorIdentity(request,colandBaseUrl(),`ghost-${signed.ghost_namespace_token}-${externalUser.id.toLowerCase()}`);
      const ghostCreation = await buildGhostManagedActorCreation({
        request,
        token: aliceToken,
        signed,
        registration,
        realmId,
        ghostBuilt,
        externalUser,
        registrationRef: registration.registration_event_ref,
      });
      const standaloneGenesis = await rawSubmitSignedEventApi(
        request,
        aliceToken,
        ghostCreation.create_event,
      );
      const standaloneGenesisText = await standaloneGenesis.text();
      // Alice cannot substitute for the creation original's actual Service producer.
      expect(standaloneGenesis.status(), standaloneGenesisText).toBe(403);
      expect(wireErrCode(JSON.parse(standaloneGenesisText))).toBe("capability_denied");
      expect(JSON.parse(standaloneGenesisText).detail).toContain("exact authenticated producer");
      const provision = await request.post(`${registryBase}/external-event`, {
        headers: authHeaders(aliceToken, "POST", `${registryBase}/external-event`),
        data: {
          coland_base_url: colandBaseUrl(),
          destination_id: colandServiceId(),
          applet_id: registration.applet_id,
          realm_id: realmId,
          external_user: externalUser,
          ghost_creation: ghostCreation,
          payload: { kind: "provision" },
        },
      });
      const provisionText = await provision.text();
      expect(provision.status(), provisionText).toBe(200);
      const provisionBody = JSON.parse(provisionText);
      const ghostActorId = managedActorId(ghostBuilt,realmId);
      expect(provisionBody.ghost_actor_id).toEqual(ghostActorId);
      // Provisioning implies no membership. A terminal child names the
      // Ghost itself; the Service cannot substitute for its original signer.
      const ghostMessageGrantRef = await grantManagedActorActions(
        request,
        aliceToken,
        signed,
        realmId,
        ghostActorId,
        ["ak.message.create"],
      );
      await rejectServiceProxyMembership({
        request,
        token: aliceToken,
        signed,
        realmId,
        actorId: ghostActorId,
        authorizationRef: ghostMessageGrantRef,
        idempotencyKey: `ghost-join-${stamp}`,
      });
      const portalStrandId = await resolveDefaultStrandId(
        request,
        aliceToken,
        realmId,
      );

      const text = `hi from outside ${stamp}`;
      const external = await request.post(`${registryBase}/external-event`, {
        headers: authHeaders(aliceToken, "POST", `${registryBase}/external-event`),
        data: {
          coland_base_url: colandBaseUrl(),
          destination_id: colandServiceId(),
          applet_id: registration.applet_id,
          realm_id: realmId,
          strand_id: portalStrandId,
          authorization_ref: ghostMessageGrantRef,
          external_user: externalUser,
          ghost_creation: ghostCreation,
          payload: { kind: "message", text },
        },
      });
      // Delivery cannot bind the Ghost's grant to the original Service producer.
      await expectAppletTransactionProblem(external, "capability_denied");
      const events = await queryRealmEventsApi(request, aliceToken, realmId);
      expect(JSON.stringify(events)).not.toContain(text);
      const acceptedEvents = Array.isArray(events.events)
        ? (events.events as Array<Record<string, unknown>>)
        : [];
      expect(acceptedEvents.some(event => event.kind === "ak.member.state" &&
        canonicalJson((event.payload as Record<string,unknown>).member_id) === canonicalJson(ghostActorId) &&
        (event.payload as Record<string,unknown>).membership === "join")).toBe(false);
      // Creation is one immutable Service original accepted in the owning
      // Realm's private control stream. It creates no PCR/Profile/Device,
      // membership, or business authorization, and leaks no private original.
      expect(ghostCreation.create_event.kind).toBe("ak.realm.actor.create");
      expect(ghostCreation.create_event.scope_ref).toEqual({kind:"realm_control",realm_id:realmId});
      expect(provisionBody.creation_ref).toMatchObject({
        event_id:ghostCreation.create_event.event_id,
        stream_ref:{kind:"realm_control",realm_id:realmId},
      });
      for (const field of ["principal_control_realm_id","profile_event_ref","accountability_grant_ref","device_id","authorization_ref"])
        expect(provisionBody).not.toHaveProperty(field);
      expect(acceptedEvents.some(event=>event.event_id===ghostCreation.create_event.event_id)).toBe(false);
      expect(ghostMessageGrantRef).not.toBe(provisionGrantRef);
      expect(ghostMessageGrantRef).not.toBe(messageGrantRef);
      // Direct delivery must also reject this proxy before revocation. The
      // valid HTTP Service signature cannot replace the RealmActor producer.
      const directText = `direct Service write after revoke ${stamp}`;
      const directWrite = serviceProxyManagedActorEvent({
        signed,
        realmId,
        actorId: ghostActorId,
        authorizationRef: ghostMessageGrantRef,
        kind: "ak.message.create",
        payload: {
          strand_id: portalStrandId,
          track_name: "discussion",
          content: { kind: "ak.content.text", body: directText },
        },
      });
      const directRejected = await rawDeliverAppletEvents(request, signed, [directWrite], `ghost-direct-proxy-${stamp}`);
      await expectAppletTransactionProblem(directRejected, "capability_denied");
      expect(await queryRealmEventsApi(request, aliceToken, realmId)).toEqual(events);
      await alicePage.gotoTimelineRealm(realmId);
      await expect(alicePage.page.locator(".message-list")).toBeVisible({timeout:30_000});
      await expect(alicePage.page.locator(".message-list")).not.toContainText(text);

      const revoke = await revokeAppletRuntime(
        request,
        aliceToken,
        alice.id,
        registration.applet_id,
        signed.applet_package.service_id,
        realmId,
        `revoke-${stamp}`,
      );
      expect(revoke.status).toBe("complete");
      expect(revoke.revoked_refs).not.toContain(registration.bot_actor_id.realm_actor_id.principal_id);
      expect(revoke.revoked_refs).not.toContain(ghostActorId.realm_actor_id.principal_id);

      const afterRevokeText = `after revoke ${stamp}`;
      const afterRevoke = await request.post(`${registryBase}/external-event`, {
        headers: authHeaders(aliceToken, "POST", `${registryBase}/external-event`),
        data: {
          coland_base_url: colandBaseUrl(),
          destination_id: colandServiceId(),
          applet_id: registration.applet_id,
          realm_id: realmId,
          strand_id: portalStrandId,
          authorization_ref: ghostMessageGrantRef,
          external_user: externalUser,
          ghost_creation: ghostCreation,
          payload: { kind: "message", text: afterRevokeText },
        },
      });
      expect(afterRevoke.status()).toBe(403);
      expect(wireErrCode(await afterRevoke.json())).toBe(
        "applet_revoked",
      );
      expect(
        JSON.stringify(await queryRealmEventsApi(request, aliceToken, realmId)),
      ).not.toContain(afterRevokeText);

      // The authenticated delivery names a previously accepted install. Its revoke fence blocks new Events.
      const directAfterRevoke = await rawDeliverAppletEvents(
        request,
        signed,
        [directWrite],
        `ghost-direct-after-revoke-${stamp}`,
      );
      const directAfterRevokeText = await directAfterRevoke.text();
      expect(directAfterRevoke.status(), directAfterRevokeText).toBe(403);
      expect(wireErrCode(JSON.parse(directAfterRevokeText)), directAfterRevokeText)
        .toBe("applet_revoked");
      expect(JSON.stringify(await queryRealmEventsApi(request, aliceToken, realmId)))
        .not.toContain(directText);
    } finally {
      await alicePage.close();
    }
  });

  test("E4.1 namespace conflict: second applet claiming same namespace is rejected with 409 applet_namespace_conflict", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-conflict-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const namespace = `bridge.conflict.${stamp}`;

    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet conflict ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });

    const first = await signPackage(request, registryBase, {
      package_id: `package:bridge:conflict-a-${stamp}`,
      namespace,
    }, { dropResponseAfterPersistence: true });
    await installApplet(
      request,
      aliceToken,
      first,
      realmId,
      `conflict-first-${stamp}`,
      { exerciseAuthoringKats: false },
    );

    const second = await signPackage(request, registryBase, {
      package_id: `package:bridge:conflict-b-${stamp}`,
      namespace,
    });
    const { response: denied } = await rawInstallApplet(
      request,
      aliceToken,
      second,
      realmId,
      `conflict-second-${stamp}`,
    );
    expect(denied.status()).toBe(409);
    expect(wireErrCode(await denied.json())).toBe("applet_namespace_conflict");
  });

  test("E4.2 capability revoke preserves Bot creation history and removes the legacy private write route", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-revoke-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet revoke ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_id: `package:bridge:revoke-${stamp}`,
      namespace: `bridge.revoke.${stamp}`,
    });
    const registration = await installApplet(
      request,
      aliceToken,
      signed,
      realmId,
      `revoke-${stamp}`,
    );
    await rejectServiceProxyMembership({
      request,
      token: aliceToken,
      signed,
      realmId,
      actorId: registration.bot_actor_id,
      authorizationRef: await grantManagedActorActions(
        request,
        aliceToken,
        signed,
        realmId,
        registration.bot_actor_id,
        ["ak.message.create"],
      ),
      idempotencyKey: `revoke-bot-join-${stamp}`,
    });

    const revoke = await revokeAppletRuntime(
      request,
      aliceToken,
      alice.id,
      registration.applet_id,
      signed.applet_package.service_id,
      realmId,
      `revoke-bot-${stamp}`,
    );
    expect(revoke.status).toBe("complete");
    expect(revoke.revoked_refs).not.toContain(registration.bot_actor_id.realm_actor_id.principal_id);

    const history = await queryRealmEventsApi(request, aliceToken, realmId);
    expect(JSON.stringify(history)).toContain("ak.applet.registration");
    expect((history.events as Array<Record<string,unknown>>).some(event=>event.kind==="ak.realm.actor.create")).toBe(false);
  });

  test("E4.3 idempotency: same applet package + same Idempotency-Key returns original registration; different key conflicts", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-idem-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet idem ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_id: `package:bridge:idem-${stamp}`,
      namespace: `bridge.idem.${stamp}`,
    });

    const firstResult = await rawInstallApplet(
      request,
      aliceToken,
      signed,
      realmId,
      `idem-${stamp}`,
    );
    const firstResponse = firstResult.response;
    expect(firstResponse.status()).toBe(201);
    const first = await firstResponse.json();
    expect(first).not.toHaveProperty("bot_actor_id");

    const secondResult = await rawInstallApplet(
      request,
      aliceToken,
      signed,
      realmId,
      `idem-${stamp}`,
      firstResult.prepared,
    );
    const secondResponse = secondResult.response;
    expect(secondResponse.status()).toBe(200);
    const second = await secondResponse.json();
    expect(second.applet_id).toBe(first.applet_id);
    expect(second).not.toHaveProperty("bot_actor_id");

    const { response: conflict } = await rawInstallApplet(
      request,
      aliceToken,
      signed,
      realmId,
      `idem-other-${stamp}`,
      firstResult.prepared,
    );
    // `(applet_id, effective_scope)` is the durable install key
    // (applet-integration.md §4b); reusing it under another Idempotency-Key is
    // the registry's `duplicate_conflict`. `applet_already_registered` is a
    // `reserved` row that no producer may emit (conformance/schema-registry.md).
    expect(conflict.status()).toBe(409);
    expect(wireErrCode(await conflict.json())).toBe("duplicate_conflict");
  });

  // COTEST-SEC-02: production-mode controller-signed package signature negative
  // tests. Spec: extensions/applet-integration.md §4.1 — `controller_principal_id` MUST
  // sign the registration; `proof` MUST be a controller DID detached proof
  // covering the canonical registration object (excluding `proof` itself), and
  // a package whose proof does not cover its body MUST be rejected. coland's
  // canonical install validator (validate_applet_package) recomputes
  // `package_digest` over the bare body and recomputes the proof
  // `payload_digest`; a package mutated after signing therefore fails closed at
  // the preview/commit gate. These run for real against coland in dev-mode —
  // no live deployment required — mirroring the runnable positive install case
  // above and the RFC 9421 inbound-signature negative cases below.

  test("E4.4 install evidence has one carrier in the caller-signed registration manifest", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-evidence-carrier-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet evidence carrier ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_id: `package:bridge:evidence-carrier-${stamp}`,
      namespace: `bridge.evidence.carrier.${stamp}`,
    });
    const previewUrl = `${colandBaseUrl()}/_arkret/self/applets/install/preview`;
    await publishAppletServiceIdDocument(request, signed);
    const prepared = await prepareAppletInstallAuthoringBasis(
      request,
      aliceToken,
      signed,
      realmId,
      { kind: "realm", realm_id: realmId },
    );
    const canonicalManifest = registrationManifestFromBasis(prepared.basis);
    const registrationEvidence = structuredClone(
      canonicalManifest.registration_epoch_evidence as Record<string, unknown>,
    );
    const missingBasis = structuredClone(prepared.basis);
    const missingManifest = (
      (missingBasis.registration_event as Record<string, unknown>)
        .payload as Record<string, unknown>
    ).manifest as Record<string, unknown>;
    delete missingManifest.registration_epoch_evidence;

    const missingEvidence = await request.fetch(previewUrl, {
      method: "POST",
      headers: {
        ...authHeaders(aliceToken, "POST", previewUrl),
        "content-type": "application/json",
      },
      data: canonicalJson({
        applet_package: signed.applet_package,
        authoring_request_basis: missingBasis,
      }),
    });
    expect(missingEvidence.status()).toBe(422);
    expect(wireErrCode(await missingEvidence.json())).toBe("schema_violation");

    const duplicateSibling = await request.fetch(previewUrl, {
      method: "POST",
      headers: {
        ...authHeaders(aliceToken, "POST", previewUrl),
        "content-type": "application/json",
      },
      data: canonicalJson({
        applet_package: signed.applet_package,
        authoring_request_basis: prepared.basis,
        // Negative-only closed-shape probe: the canonical carrier is nested in
        // `authoring_request_basis.registration_event.payload.manifest`.
        registration_epoch_evidence: registrationEvidence,
      }),
    });
    expect(duplicateSibling.status()).toBe(422);
    expect(wireErrCode(await duplicateSibling.json())).toBe("schema_violation");

    const misplacedPackage = {
      ...signed.applet_package,
      // Negative-only package probe; no positive helper carries this sibling.
      registration_epoch_evidence: registrationEvidence,
    };
    const misplaced = await request.fetch(previewUrl, {
      method: "POST",
      headers: {
        ...authHeaders(aliceToken, "POST", previewUrl),
        "content-type": "application/json",
      },
      data: canonicalJson({
        applet_package: misplacedPackage,
        authoring_request_basis: prepared.basis,
      }),
    });
    expect(misplaced.status()).toBe(422);
    expect(wireErrCode(await misplaced.json())).toBe("schema_violation");

    // The nested evidence is schema-bound through
    // `applet-install-authoring.schema.json#/$defs/registration_event` to
    // `applet-registration-epoch-evidence.schema.json`: a shape violation is
    // `schema_violation` (422). The sealed registration epoch also binds the
    // service DID, document digest and accepted signing keys. Changing those
    // inputs without changing the signed package fails transcript validation
    // before service DID resolution can decide a current-state mismatch.
    const expectNestedEvidenceRejected = async (
      label: string,
      evidence: Record<string, unknown>,
      expected: { status: 422; code: "schema_violation" },
    ) => {
      const candidate = await prepareAppletInstallAuthoringBasis(
        request,
        aliceToken,
        signed,
        realmId,
        { kind: "realm", realm_id: realmId },
        (manifest) => {
          manifest.registration_epoch_evidence = evidence;
        },
      );
      const denied = await request.fetch(previewUrl, {
        method: "POST",
        headers: {
          ...authHeaders(aliceToken, "POST", previewUrl),
          "content-type": "application/json",
        },
        data: canonicalJson({
          applet_package: signed.applet_package,
          authoring_request_basis: candidate.basis,
        }),
      });
      const deniedBody = await denied.json();
      expect(denied.status(), `${label}: ${JSON.stringify(deniedBody)}`).toBe(
        expected.status,
      );
      expect(wireErrCode(deniedBody), label).toBe(expected.code);
    };
    const schemaViolation = { status: 422, code: "schema_violation" } as const;

    // `accepted_signing_keys` is `minItems: 1`.
    const emptyKeys = structuredClone(registrationEvidence);
    emptyKeys.accepted_signing_keys = [];
    await expectNestedEvidenceRejected(
      "empty accepted key set",
      emptyKeys,
      schemaViolation,
    );

    // Only `did:webvh` and `did:key` are admitted evidence methods.
    const currentSnapshotDid = structuredClone(registrationEvidence);
    currentSnapshotDid.did = "did:web:swapped-applet.example";
    await expectNestedEvidenceRejected(
      "did:web current snapshot",
      currentSnapshotDid,
      schemaViolation,
    );

    // A schema-valid did:webvh naming another service breaks the sealed epoch.
    const serviceDid = String(registrationEvidence.did);
    const swappedDid = serviceDid.replace(
      /^(did:webvh:[^:]+):.+$/,
      "$1:swapped-applet.example",
    );
    if (swappedDid === serviceDid) {
      throw new Error(`fixture service DID is not did:webvh: ${serviceDid}`);
    }
    const swappedService = structuredClone(registrationEvidence);
    swappedService.did = swappedDid;
    await expectNestedEvidenceRejected(
      "swapped service DID",
      swappedService,
      schemaViolation,
    );

    const rotatedSnapshot = structuredClone(registrationEvidence);
    rotatedSnapshot.document_digest = `sha256:${"44".repeat(32)}`;
    const rotatedKeys = rotatedSnapshot.accepted_signing_keys;
    if (!Array.isArray(rotatedKeys) || rotatedKeys.length === 0) {
      throw new Error(
        "fixture registration evidence has no accepted signing key",
      );
    }
    (rotatedKeys[0] as Record<string, unknown>).public_key_digest =
      `sha256:${"55".repeat(32)}`;
    await expectNestedEvidenceRejected(
      "rotated DID snapshot under the sealed epoch",
      rotatedSnapshot,
      schemaViolation,
    );
  });

  test("E4.4a runtime service identity cannot substitute for controller_principal_id", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-service-as-controller-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet service as controller ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_id: `package:bridge:service-as-controller-${stamp}`,
      namespace: `bridge.service.as.controller.${stamp}`,
    });
    const serviceAsController = tamperSignedPackage(signed, (pkg) => {
      pkg.controller_principal_id = pkg.service_id;
    });

    const { response: denied } = await rawInstallApplet(
      request,
      aliceToken,
      serviceAsController,
      realmId,
      `service-as-controller-${stamp}`,
    );
    expect(denied.status()).toBe(422);
    expect(wireErrCode(await denied.json())).toBe("schema_violation");
  });

  test("E4.5 tampered package body: post-signing mutation breaks package_digest and is rejected with schema_violation", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-tamper-body-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet tamper body ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_id: `package:bridge:tamper-body-${stamp}`,
      namespace: `bridge.tamper.body.${stamp}`,
    });

    // Mutate the signed package body WITHOUT re-signing: the sealed
    // `package_digest` and the controller proof now cover a different byte
    // sequence than what is submitted. coland recomputes the digest over the
    // bare body and MUST reject the mismatch.
    // The distribution ID is covered by the package seal, but is not part of
    // registration epoch or grant approval. Keep those independent gates valid
    // so this mutation reaches the package-digest check.
    const tampered = tamperSignedPackage(signed, (pkg) => {
      pkg.package_id = `${String(pkg.package_id)}:tampered`;
    });
    expect(tampered.applet_package.package_digest).toBe(signed.applet_package.package_digest);
    expect(tampered.applet_package.proof).toEqual(signed.applet_package.proof);
    const historyBefore = await queryRealmEventsApi(request, aliceToken, realmId);

    const { response: denied } = await rawInstallApplet(
      request,
      aliceToken,
      tampered,
      realmId,
      `tamper-body-${stamp}`,
    );
    expect(denied.status()).toBe(422);
    expect(wireErrCode(await denied.json())).toBe("schema_violation");
    expect(await queryRealmEventsApi(request, aliceToken, realmId)).toEqual(historyBefore);
  });

  test("E4.6 tampered proof: proof that no longer covers the package body is rejected with proof_invalid", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-tamper-proof-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet tamper proof ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_id: `package:bridge:tamper-proof-${stamp}`,
      namespace: `bridge.tamper.proof.${stamp}`,
    });

    // Keep `package_digest` consistent with the body, but corrupt the proof's
    // `payload_digest` so the controller proof no longer covers the canonical
    // registration object. §4.1: the proof MUST cover the body; coland
    // recomputes the payload digest and MUST reject the mismatch.
    const tampered = tamperSignedPackage(signed, (pkg) => {
      const proof = pkg.proof as Record<string, unknown> | undefined;
      if (!proof) {
        throw new Error("signed package is missing controller proof");
      }
      proof.payload_digest = `sha256:${"0".repeat(64)}`;
    });

    const { response: denied } = await rawInstallApplet(
      request,
      aliceToken,
      tampered,
      realmId,
      `tamper-proof-${stamp}`,
    );
    expect(denied.status()).toBe(400);
    // `proof_invalid` is a registered reason code, not a top-level one.
    const deniedBody = (await denied.json()) as { reason_code?: unknown };
    expect(wireErrCode(deniedBody)).toBe("param_invalid");
    expect(deniedBody.reason_code).toBe("proof_invalid");
  });

  test("E4.7 an exact successful install replay remains byte-stable", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-commit-expiry-${stamp}`);
    await ensureRegistered(request, alice);
    const token = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, token, {
      title: `applet commit expiry ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });

    const succeedsBeforeExpiry = await signPackage(request, registryBase, {
      package_id: `package:bridge:replay-expired-${stamp}`,
      namespace: `bridge.replay.expired.${stamp}`,
    });
    const idempotencyKey = `success-then-expired-${stamp}`;
    const first = await rawInstallApplet(
      request,
      token,
      succeedsBeforeExpiry,
      realmId,
      idempotencyKey,
      undefined,
      { exerciseAuthoringKats: false },
    );
    expect([200, 201]).toContain(first.response.status());
    const firstOutcome = await first.response.json();
    if (!first.prepared) {
      throw new Error(
        "successful install omitted its exact prepared commit bytes",
      );
    }
    const replay = await rawInstallApplet(
      request,
      token,
      succeedsBeforeExpiry,
      realmId,
      idempotencyKey,
      first.prepared,
      { exerciseAuthoringKats: false },
    );
    expect(replay.response.status()).toBe(200);
    expect(canonicalJson(await replay.response.json())).toBe(
      canonicalJson(firstOutcome),
    );
  });
});

// Spec: extensions/applet-integration.md §7.3.1. The inbound direction
// app/bridge → arkret edge (`POST /_arkret/edge/applet/transactions`) MUST
// verify an RFC 9421 HTTP Message Signature per delivery before processing any
// event or side effect.
test.describe("applet inbound transaction push — per-delivery source signature", () => {
  const TRANSACTIONS_PATH = "/_arkret/edge/applet/transactions";

  function transactionPushBody(args: {
    stamp: number;
    sourceServiceId?: string;
    realmId?: string;
    actorId?: ActorId;
    appletId?: string;
    authorizationRef?: string;
    verificationMethod?: string;
    signingKey?: KeyObject;
  }) {
    const sourceServiceId = args.sourceServiceId ?? colandServiceId();
    const realmId = args.realmId ?? typedId("realm");
    const actorId = args.actorId ?? serviceActorId(sourceServiceId);
    const verificationMethod =
      args.verificationMethod ??
      `${colandServiceDid()}#applet-service-key`;
    const appletId = args.appletId ?? typedAppletId();
    const unidentified = {
      kind: "ak.applet.bridge_error",
      realm_id: realmId,
      scope_ref: {kind: "realm", realm_id: realmId},
      actor_id: actorId,
      created_at: canonicalEventTimestamp(),
      payload: {
        applet_id: appletId,
        realm_id: realmId,
        failed_transaction_ref: typedId("event"),
        error_class: "external_network",
        error_code: "external_unavailable",
        retriable: true,
        visibility_scope: "realm_members",
      },
      authorization_ref: args.authorizationRef ?? typedId("grant"),
      applet_id: appletId,
    };
    // The Service Event's id is derived from the Event, so the envelope is
    // assembled first and identified afterwards.
    const event = {
      ...unidentified,
      event_id: sdkEventDerivedIds(unidentified).event_id,
    };
    return {
      applet_id: unidentified.applet_id,
      source_id: sourceServiceId,
      events: [
        {
          ...event,
          producer_proof: appletEventProof(
            verificationMethod,
            event,
            args.signingKey,
          ),
        },
      ],
    };
  }

  // RFC 9457 Problem `type` is the sole machine discriminator.  The operation
  // registry deliberately forbids a second generic `reason`/`reason_code`
  // discriminator for these signature failures.
  function signatureReason(body: unknown): string | undefined {
    return wireErrCode(body);
  }

  async function setupBearer(request: APIRequestContext): Promise<string> {
    const stamp = Date.now();
    const alice = uniqueUser(`applet-inbound-${stamp}`);
    await ensureRegistered(request, alice);
    return issueUserSession(request, alice);
  }

  test("AC signed Signal-only ingress preserves independent producer proof and has no durable Event refs", async ({ request }, testInfo) => {
    test.setTimeout(300_000);
    const stamp = Date.now();
    const alice = uniqueUser(`ac-signal-alice-${stamp}`), bob = uniqueUser(`ac-signal-bob-${stamp}`);
    await ensureRegistered(request, alice); await ensureRegistered(request, bob);
    const token = await issueUserSession(request, alice), bobToken = await issueUserSession(request, bob);
    const realm = await createRealmApi(request, token, { title: `AC Signal ${stamp}`, ownerId: alice.id, mls_activated: false, history_access: "since_join" });
    const joined = await joinRealmMemberByInviteApi(request, token, realm, { id: bob.id, token: bobToken });
    const membershipCommitId = (joined.commit as Record<string, unknown>).commit_id;
    if (typeof membershipCommitId !== "string") throw new Error("accepted join did not return its membership Commit");
    await activateRealmMlsApi(request, { id: alice.id, deviceId: alice.deviceId, token }, realm);
    await addRealmMlsMemberApi(request, realm, { id: bob.id, deviceId: bob.deviceId, token: bobToken }, { membershipCommitId });
    const signed = await signPackage(request, requireMockAppletRegistry(), { package_id: `package:ac-signal:${stamp}`, namespace: `ac.signal.${stamp}`, capabilities: ["ak.applet.bridge_error"] });
    const installed = await rawInstallApplet(request, token, signed, realm, `ac-signal-install-${stamp}`, undefined, { exerciseAuthoringKats: false });
    expect(installed.response.status(), await installed.response.text()).toBe(201);
    const { buildSignalEnvelope, prepareSignalEnvelope, captureSignalEnvelopes } = await import("../../helpers/webrtc");
    const strand = await resolveDefaultStrandId(request, token, realm);
    const envelope = buildSignalEnvelope({ actorId: alice.id, deviceId: alice.deviceId, realmId: realm, plaintext: { kind: "ak.typing", strand_id: strand, typing: true, payload_sequence: Date.now().toString(), ttl_ms: 25_000 } });
    await prepareSignalEnvelope(request, token, envelope);
    const body = { applet_id: signed.applet_package.applet_id, source_id: signed.applet_package.service_id, signals: [envelope] };
    const keyId = String((signed.applet_package.webhook_signature_policy as Record<string, unknown>).key_ref);
    const targetUri = `${colandBaseUrl()}${TRANSACTIONS_PATH}`;
    const delivery = async (payload: Record<string, unknown>, key: string) => request.post(targetUri, {
      headers: signedAppletTransactionHeaders({ body: payload, targetUri, sourceServiceId: body.source_id, destinationServiceId: colandServiceId(), idempotencyKey: key, keyId, signingKey: signed.service_signing_private_key }), data: canonicalJson(payload),
    });
    const before = await queryRealmEventsApi(request, token, realm);
    const captured = await captureSignalEnvelopes(bobToken, realm, () => delivery(body, `ac-signal-${stamp}`));
    expect(captured.result.status(), await captured.result.text()).toBe(200);
    expect(await captured.result.json()).toMatchObject({ status: "accepted", committed_event_refs: [] });
    expect(captured.envelopes).toHaveLength(1);
    expect(captured.envelopes[0]).toEqual(envelope);
    const replay = await captureSignalEnvelopes(bobToken, realm, () => delivery(body, `ac-signal-${stamp}`));
    expect(await replay.result.json()).toMatchObject({ status: "accepted", committed_event_refs: [] });
    expect(replay.envelopes).toHaveLength(0);
    expect(await queryRealmEventsApi(request, token, realm)).toEqual(before);
    const forged = JSON.parse(canonicalJson(body));
    const forgedParts = String(forged.signals[0].proof.jws).split(".");
    const forgedSignature = Buffer.from(forgedParts[2]!, "base64url");
    expect(forgedSignature).toHaveLength(64);
    forgedSignature[0] = forgedSignature[0]! ^ 1;
    forgedParts[2] = forgedSignature.toString("base64url");
    forged.signals[0].proof.jws = forgedParts.join(".");
    const denied = await delivery(forged, `ac-signal-forged-${stamp}`);
    expect(denied.status(), await denied.text()).toBe(200);
    expect(await denied.json()).toMatchObject({ status: "rejected", rejections: [{ reason_code: "proof_invalid" }] });
    const retired = await delivery({ ...body, committed_events: [] }, `ac-signal-retired-${stamp}`);
    expect(retired.ok()).toBe(false);
    await revokeAppletRuntime(request, token, alice.id, body.applet_id, body.source_id, realm, `ac-signal-revoke-${stamp}`);
    const fenced = await delivery(body, `ac-signal-fenced-${stamp}`);
    expect(fenced.ok(), await fenced.text()).toBe(false);
    expect(wireErrCode(await fenced.json())).toBe("applet_revoked");
    await testInfo.attach("signal-only-live-observation", { body: JSON.stringify({ applet_id: body.applet_id, service_id: body.source_id, realm_id: realm, receiver_actor: accountActorId(bob.id), received_envelopes: captured.envelopes.length, replay_received_envelopes: replay.envelopes.length, accepted: await captured.result.json(), forged: await denied.json(), revoked: await fenced.json() }, null, 2), contentType: "application/json" });
  });

  test("valid applet service signature inbound transaction push → 200 accepted", async ({
    request,
  }) => {
    test.setTimeout(300_000);
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-inbound-ok-${stamp}`);
    await test.step("inbound preparation: ensureRegistered", () => ensureRegistered(request, alice), { box: true });
    const token = await test.step("inbound preparation: token", () => issueUserSession(request, alice), { box: true });
    const realmId = await test.step("inbound preparation: realmId", () => createAppletInstallRealm(request, token, {
      title: `applet inbound signed ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    }), { box: true });
    const signed = await test.step("inbound preparation: signed", () => signPackage(request, registryBase, {
      package_id: `package:bridge:inbound-${stamp}`,
      namespace: `bridge.inbound.${stamp}`,
      capabilities: ["ak.message.create", "ak.applet.bridge_error"],
      webhook_signature_policy: {
        kind: "http_message_signature",
        accepted_signature_algorithms: ["ed25519"],
      },
    }), { box: true });
    const sourceServiceId = signed.applet_package.service_id;
    const registration = await test.step("inbound preparation: registration", () => installApplet(
      request,
      token,
      signed,
      realmId,
      `inbound-install-${stamp}`,
    ), { box: true });
    const botGrantRef = await test.step("inbound preparation: botGrantRef", () => grantManagedActorActions(
      request,
      token,
      signed,
      realmId,
      registration.bot_actor_id,
      ["ak.message.create"],
    ), { box: true });
    const idempotencyKey = `inbound-ok-${stamp}`;
    const body = transactionPushBody({
      stamp,
      sourceServiceId,
      realmId,
      actorId: serviceActorId(sourceServiceId),
      appletId: registration.applet_id,
      authorizationRef: capabilityGrantRefForAction(registration, "ak.applet.bridge_error"),
      verificationMethod: String(
        (signed.applet_package.webhook_signature_policy as Record<string, unknown>).key_ref,
      ),
      signingKey: signed.service_signing_private_key,
    });
    const targetUri = `${colandBaseUrl()}${TRANSACTIONS_PATH}`;
    const deliveryCreated = Math.floor(Date.now() / 1000);
    const resp = await test.step("inbound preparation: resp", () => request.post(targetUri, {
      headers: {
        ...signedAppletTransactionHeaders({
          body,
          targetUri,
          sourceServiceId,
          keyId: String(
            (signed.applet_package.webhook_signature_policy as Record<string, unknown>)
              .key_ref,
          ),
          destinationServiceId: colandServiceId(),
          idempotencyKey,
          created: deliveryCreated,
          signingKey: signed.service_signing_private_key,
        }),
      },
      data: canonicalJson(body),
    }), { box: true });
    const responseText = await test.step("inbound preparation: responseText", () => resp.text(), { box: true });
    expect(resp.status(), responseText).toBe(200);
    const outcome = JSON.parse(responseText) as {
      status: "accepted" | "partial" | "rejected";
      rejections?: unknown[];
      committed_event_refs?: Array<Record<string, unknown>>;
    };
    expect(outcome.status, JSON.stringify(outcome.rejections ?? [])).toBe("accepted");
    expect(outcome.rejections ?? []).toEqual([]);
    // applet-integration.md §11.1 / applet_transaction_response_body: an accepted
    // Applet→Station submission names the exact Commit of every admitted Event.
    expect(outcome.committed_event_refs?.map((ref) => ref.event_id)).toEqual([
      body.events[0].event_id,
    ]);
    const timeline = await test.step("inbound preparation: timeline", () => queryRealmEventsApi(request, token, realmId), { box: true });
    const accepted = (timeline.events as Array<Record<string, unknown>>).find(
      (event) => event.event_id === body.events[0].event_id,
    );
    expect(accepted, "producer-only inbound is persisted as an accepted Event").toBeDefined();
    expect(accepted?.actor_id).toEqual(serviceActorId(sourceServiceId));
    expect(accepted?.executed_by).toBeUndefined();
    // The unique original producer proof is preserved byte-for-byte; no
    // Station signature joins the Event proof model.
    const producerProof = accepted?.producer_proof as Record<string, unknown>;
    expect(producerProof).toEqual(body.events[0].producer_proof);
    expect(producerProof.kind).toBe("detached_jws");
    expect(producerProof).not.toHaveProperty("signer_resolution_evidence_ref");
    expect(accepted).not.toHaveProperty("proofs");

    const deliver = async (payload: Record<string, unknown>, key: string) => request.post(targetUri, {
      headers: signedAppletTransactionHeaders({
        body: payload, targetUri, sourceServiceId,
        keyId: String((signed.applet_package.webhook_signature_policy as Record<string, unknown>).key_ref),
        destinationServiceId: colandServiceId(), idempotencyKey: key,
        created: key === idempotencyKey ? deliveryCreated : undefined,
        signingKey: signed.service_signing_private_key,
      }),
      data: canonicalJson(payload),
    });
    const retry = await test.step("inbound preparation: retry", () => deliver(body, `inbound-event-retry-${stamp}`), { box: true });
    expect(retry.status(), await retry.text()).toBe(200);
    expect((await retry.json()).status).toBe("accepted");
    const transactionRetry = await test.step("inbound preparation: transactionRetry", () => deliver(body, idempotencyKey), { box: true });
    expect(transactionRetry.status(), await transactionRetry.text()).toBe(200);
    expect(await transactionRetry.json()).toEqual(JSON.parse(responseText));
    // The accepted Event ID is bound to its original bytes, including the
    // producer proof. A changed envelope conflicts during delivery preflight.
    const { producer_proof: originalProducer, ...previousUnsigned } = body.events[0];
    for (const [label, submittedProof] of [
      [
        "foreign-key-producer",
        appletEventProof(
          String(originalProducer.verification_method),
          previousUnsigned,
          generateWebvhKey().privateKey,
        ),
      ],
      [
        "replaced-producer",
        { ...originalProducer, jws: `${String(originalProducer.jws).slice(0, -8)}AAAAAAAA` },
      ],
    ] as const) {
      const forbidden = { ...body, events: [{ ...previousUnsigned, producer_proof: submittedProof }] };
      const rejected = await deliver(forbidden, `inbound-forbidden-${label}-${stamp}`);
      await expectAppletTransactionProblem(rejected, "duplicate_conflict");
    }
    // The retired `proofs[]` carrier is not an Event Envelope member
    // (event-envelope.schema.json is closed and requires producer_proof).
    const legacyCarrier = {
      ...body,
      events: [{ ...previousUnsigned, proofs: [originalProducer] }],
    };
    const legacy = await test.step("inbound preparation: legacy", () => deliver(legacyCarrier, `inbound-legacy-proofs-${stamp}`), { box: true });
    const legacyText = await test.step("inbound preparation: legacyText", () => legacy.text(), { box: true });
    expect(legacy.status(), legacyText).toBe(422);
    expect(wireErrCode(JSON.parse(legacyText))).toBe("schema_violation");
    const after = await test.step("inbound preparation: after", () => queryRealmEventsApi(request, token, realmId), { box: true });
    const retained = (after.events as Array<Record<string, unknown>>).filter((event) => event.event_id === body.events[0].event_id);
    expect(retained).toHaveLength(1);
    expect(retained[0].producer_proof).toEqual(originalProducer);

    // A Service-actor self-signed write (§8): no delegation, so no
    // executed_by. Its explicit grant must name the Service subject pair
    // `(service_id, target_station_id)` (§4b), and is signed with the same
    // registration producer key.
    const serviceDraft = {
      kind: "ak.applet.bridge_error",
      realm_id: realmId,
      scope_ref: { kind: "realm", realm_id: realmId },
      actor_id: serviceActorId(sourceServiceId),
      applet_id: registration.applet_id,
      authorization_ref: capabilityGrantRefForAction(registration, "ak.applet.bridge_error"),
      created_at: canonicalEventTimestamp(),
      payload: {
        applet_id: registration.applet_id,
        realm_id: realmId,
        failed_transaction_ref: body.events[0].event_id,
        error_class: "external_network",
        error_code: "external_unavailable",
        retriable: true,
        visibility_scope: "realm_members",
      },
    };
    for (const [label, forbiddenDraft, expectedProblem] of [
      ["borrowed-bot-grant", { ...serviceDraft, authorization_ref: botGrantRef }, "capability_denied"],
      ["account-masquerade", { ...serviceDraft, actor_id: accountActorId(sourceServiceId) }, "failed_precondition"],
    ] as const) {
      const unsigned = { ...forbiddenDraft, event_id: sdkEventDerivedIds(forbiddenDraft).event_id };
      const forbiddenEvent = {
        ...unsigned,
        producer_proof: appletEventProof(String(originalProducer.verification_method), unsigned, signed.service_signing_private_key),
      };
      const rejected = await deliver({ ...body, events: [forbiddenEvent] }, `inbound-service-${label}-${stamp}`);
      await expectAppletTransactionProblem(rejected, expectedProblem);
      const history = await queryRealmEventsApi(request, token, realmId);
      expect((history.events as Array<Record<string, unknown>>).some((event) => event.event_id === forbiddenEvent.event_id)).toBe(false);
    }
    const authorizedServiceUnsigned = {
      ...serviceDraft,
      event_id: sdkEventDerivedIds(serviceDraft).event_id,
    };
    const serviceEvent = {
      ...authorizedServiceUnsigned,
      producer_proof: appletEventProof(
        String(originalProducer.verification_method),
        authorizedServiceUnsigned,
        signed.service_signing_private_key,
      ),
    };
    const serviceResponse = await test.step("inbound preparation: serviceResponse", () => deliver({ ...body, events: [serviceEvent] }, `inbound-service-self-${stamp}`), { box: true });
    const serviceResponseText = await test.step("inbound preparation: serviceResponseText", () => serviceResponse.text(), { box: true });
    expect(serviceResponse.status(), serviceResponseText).toBe(200);
    expect(JSON.parse(serviceResponseText).status, serviceResponseText).toBe("accepted");
    const serviceHistory = await test.step("inbound preparation: serviceHistory", () => queryRealmEventsApi(request, token, realmId), { box: true });
    const acceptedService = (serviceHistory.events as Array<Record<string, unknown>>).find((event) => event.event_id === serviceEvent.event_id);
    expect(acceptedService?.actor_id).toEqual(serviceActorId(sourceServiceId));
    expect(acceptedService?.executed_by).toBeUndefined();
    expect(acceptedService?.producer_proof).toEqual(serviceEvent.producer_proof);

    const nextUnidentified = {
      ...previousUnsigned,
      created_at: canonicalEventTimestamp(),
      payload: { ...previousUnsigned.payload, error_code: `race_${stamp}` },
    };
    const nextUnsigned = {
      ...nextUnidentified,
      event_id: sdkEventDerivedIds(nextUnidentified).event_id,
    };
    const next = {
      ...nextUnsigned,
      producer_proof: appletEventProof(
        String(originalProducer.verification_method),
        nextUnsigned,
        signed.service_signing_private_key,
      ),
    };
    let racingDelivery: ReturnType<typeof deliver> | undefined;
    const revoked = await test.step("inbound preparation: revoked", () => revokeAppletRuntime(request, token, alice.id, registration.applet_id, signed.applet_package.service_id, realmId, `inbound-revoke-${stamp}`, () => {
      racingDelivery = deliver({ ...body, events: [next] }, `inbound-revoke-race-${stamp}`);
      return racingDelivery;
    }), { box: true });
    expect(revoked.status).toBe("complete");
    expect(racingDelivery).toBeDefined();
    const raceResponse = await test.step("inbound preparation: raceResponse", () => racingDelivery!, { box: true });
    const raceText = await test.step("inbound preparation: raceText", () => raceResponse.text(), { box: true });
    const raceOutcome = JSON.parse(raceText);
    const racedHistory = await test.step("inbound preparation: racedHistory", () => queryRealmEventsApi(request, token, realmId), { box: true });
    const racedEvents = racedHistory.events as Array<Record<string, unknown>>;
    const racedEvent = racedEvents.find((event) => event.event_id === next.event_id);
    if (raceResponse.status() === 200 && raceOutcome.status === "accepted") {
      expect(racedEvent).toBeDefined();
      expect(racedEvents.filter((event) => event.event_id === next.event_id)).toHaveLength(1);
      expect(racedEvent!.producer_proof).toEqual(next.producer_proof);
    } else {
      // A delivery rejected after the fence reports the revoked exact install.
      if (raceResponse.status() !== 200) {
        expect(raceResponse.status(), raceText).toBe(403);
        expect(wireErrCode(raceOutcome), raceText).toBe("applet_revoked");
      }
      expect(racedEvent).toBeUndefined();
    }
    const fencedUnidentified = {
      ...previousUnsigned,
      created_at: canonicalEventTimestamp(),
      payload: { ...previousUnsigned.payload, error_code: `fenced_${stamp}` },
    };
    const fencedUnsigned = {
      ...fencedUnidentified,
      event_id: sdkEventDerivedIds(fencedUnidentified).event_id,
    };
    const fenced = {
      ...fencedUnsigned,
      producer_proof: appletEventProof(
        String(originalProducer.verification_method),
        fencedUnsigned,
        signed.service_signing_private_key,
      ),
    };
    // Both subsequent deliveries must report the committed revoke fence.
    const afterRevoke = await test.step("inbound preparation: afterRevoke", () => deliver({ ...body, events: [fenced] }, `inbound-after-revoke-${stamp}`), { box: true });
    const afterRevokeText = await test.step("inbound preparation: afterRevokeText", () => afterRevoke.text(), { box: true });
    expect(afterRevoke.status(), afterRevokeText).toBe(403);
    expect(wireErrCode(JSON.parse(afterRevokeText)), afterRevokeText).toBe(
      "applet_revoked",
    );
    const fencedServiceDraft = { ...serviceDraft, created_at: canonicalEventTimestamp() };
    const fencedServiceUnsigned = { ...fencedServiceDraft, event_id: sdkEventDerivedIds(fencedServiceDraft).event_id };
    const fencedService = {
      ...fencedServiceUnsigned,
      producer_proof: appletEventProof(String(originalProducer.verification_method), fencedServiceUnsigned, signed.service_signing_private_key),
    };
    const serviceAfterRevoke = await test.step("inbound preparation: serviceAfterRevoke", () => deliver({ ...body, events: [fencedService] }, `inbound-service-after-revoke-${stamp}`), { box: true });
    const serviceAfterRevokeText = await test.step("inbound preparation: serviceAfterRevokeText", () => serviceAfterRevoke.text(), { box: true });
    expect(serviceAfterRevoke.status(), serviceAfterRevokeText).toBe(403);
    expect(wireErrCode(JSON.parse(serviceAfterRevokeText)), serviceAfterRevokeText).toBe("applet_revoked");
    const historical = await test.step("inbound preparation: historical", () => queryRealmEventsApi(request, token, realmId), { box: true });
    const historicalEvents = historical.events as Array<Record<string, unknown>>;
    expect(historicalEvents.find((event) => event.event_id === previousUnsigned.event_id)?.producer_proof).toEqual(originalProducer);
    expect(historicalEvents.some((event) => event.event_id === fenced.event_id)).toBe(false);
    expect(historicalEvents.some((event) => event.event_id === fencedService.event_id)).toBe(false);
  });

  test("missing Signature (bearer-only) inbound transaction push → 401 http_signature_required", async ({
    request,
  }) => {
    const token = await setupBearer(request);
    const stamp = Date.now();
    // Keep the otherwise complete delivery headers, but omit both RFC 9421
    // signature headers. Session authorization alone MUST NOT authenticate the
    // source service. §7.3.1: reject.
    const transactionUrl = `${colandBaseUrl()}${TRANSACTIONS_PATH}`;
    const body = transactionPushBody({ stamp });
    const unsignedDeliveryHeaders = signedAppletTransactionHeaders({
      body,
      targetUri: transactionUrl,
      sourceServiceId: colandServiceId(),
      keyId: `${colandServiceDid()}#applet-service-key`,
      destinationServiceId: colandServiceId(),
      idempotencyKey: `inbound-nosig-${stamp}`,
    });
    delete unsignedDeliveryHeaders.signature;
    delete unsignedDeliveryHeaders["signature-input"];
    const resp = await request.post(transactionUrl, {
      headers: {
        ...authHeaders(token, "POST", transactionUrl),
        ...unsignedDeliveryHeaders,
      },
      data: canonicalJson(body),
    });
    const responseText = await resp.text();
    expect(resp.status(), responseText).toBe(401);
    expect(signatureReason(JSON.parse(responseText))).toBe(
      "http_signature_required",
    );
  });

  test("invalid/forged Signature inbound transaction push → 401 http_signature_invalid", async ({
    request,
  }) => {
    test.setTimeout(300_000);
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-inbound-forged-${stamp}`);
    await ensureRegistered(request, alice);
    const token = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, token, {
      title: `applet inbound forged signature ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_id: `package:bridge:inbound-forged-${stamp}`,
      namespace: `bridge.inbound.forged.${stamp}`,
      capabilities: ["ak.message.create"],
      webhook_signature_policy: {
        kind: "http_message_signature",
        accepted_signature_algorithms: ["ed25519"],
      },
    });
    const registration = await installApplet(
      request,
      token,
      signed,
      realmId,
      `inbound-forged-install-${stamp}`,
      { exerciseAuthoringKats: false },
    );
    const sourceServiceId = signed.applet_package.service_id;
    const verificationMethod = String(
      (signed.applet_package.webhook_signature_policy as Record<string, unknown>).key_ref,
    );

    // Establish the exact active install and current webhook key first. The
    // request is otherwise signed correctly with that key; only Signature bytes
    // are then replaced, so a 401 proves the RFC 9421 verification gate rather
    // than the no-install 403 gate from §7.3.1.
    const transactionUrl = `${colandBaseUrl()}${TRANSACTIONS_PATH}`;
    const body = transactionPushBody({
      stamp,
      sourceServiceId,
      realmId,
      appletId: registration.applet_id,
      verificationMethod,
      signingKey: signed.service_signing_private_key,
    });
    const forgedHeaders = signedAppletTransactionHeaders({
      body,
      targetUri: transactionUrl,
      sourceServiceId,
      keyId: verificationMethod,
      destinationServiceId: colandServiceId(),
      idempotencyKey: `inbound-badsig-${stamp}`,
      signingKey: signed.service_signing_private_key,
    });
    // Keep the canonical body digest, covered components, key id and freshness
    // window valid so this case changes only the signature bytes.
    forgedHeaders.signature =
      "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:";
    const resp = await request.post(transactionUrl, {
      headers: {
        ...authHeaders(token, "POST", transactionUrl),
        ...forgedHeaders,
      },
      data: canonicalJson(body),
    });
    expect(resp.status()).toBe(401);
    expect(signatureReason(await resp.json())).toBe("http_signature_invalid");
  });

  test("expired signature window inbound transaction push → 401 signature_window_invalid", async ({
    request,
  }) => {
    const token = await setupBearer(request);
    const stamp = Date.now();
    const sourceServiceId = colandServiceId();
    const idempotencyKey = `inbound-expired-${stamp}`;
    const body = transactionPushBody({ stamp, sourceServiceId });
    const targetUri = `${colandBaseUrl()}${TRANSACTIONS_PATH}`;
    // created/expires far in the past → outside the §7.3.1 freshness window
    // (expires-created ≤ 300s, created within ±30s skew, expires not past). Even
    // a byte-identical replay after replay-cache eviction MUST be rejected on the
    // created/expires check alone.
    const expired = await request.post(targetUri, {
      headers: {
        ...authHeaders(token, "POST", targetUri),
        ...signedAppletTransactionHeaders({
          body,
          targetUri,
          sourceServiceId,
          keyId: `${colandServiceDid()}#applet-service-key`,
          destinationServiceId: colandServiceId(),
          idempotencyKey,
          created: 1_000_000_000,
          expires: 1_000_000_200,
        }),
      },
      data: canonicalJson(body),
    });
    expect(expired.status()).toBe(401);
    expect(signatureReason(await expired.json())).toBe(
      "signature_window_invalid",
    );
  });
});

function signedAppletTransactionHeaders(args: {
  body: Record<string, unknown>;
  targetUri: string;
  sourceServiceId: string;
  keyId?: string;
  destinationServiceId: string;
  idempotencyKey: string;
  created?: number;
  expires?: number;
  signingKey?: KeyObject;
}): Record<string, string> {
  const canonicalBody = Buffer.from(canonicalJson(args.body), "utf8");
  const contentDigest = `sha-256=:${createHash("sha256").update(canonicalBody).digest("base64")}:`;
  const created = args.created ?? Math.floor(Date.now() / 1000);
  const expires = args.expires ?? created + 300;
  const keyid = args.keyId ?? `${args.sourceServiceId}#applet-service-key`;
  const selector = operationSelector("POST", args.targetUri);
  if (!selector) {
    throw new Error(`applet transaction has no registered operation selector: ${args.targetUri}`);
  }
  const signatureParams =
    `("@method" "@target-uri" "@authority" "content-digest" "arkret-operation" ` +
    `"source-service-id" "destination-service-id" "idempotency-key");` +
    `created=${created};expires=${expires};keyid="${keyid}";alg="ed25519"`;
  const signatureBase = [
    `"@method": POST`,
    `"@target-uri": ${args.targetUri}`,
    `"@authority": ${new URL(args.targetUri).host}`,
    `"content-digest": ${contentDigest}`,
    `"arkret-operation": ${selector}`,
    `"source-service-id": ${args.sourceServiceId}`,
    `"destination-service-id": ${args.destinationServiceId}`,
    `"idempotency-key": ${args.idempotencyKey}`,
    `"@signature-params": ${signatureParams}`,
  ].join("\n");
  const signature = sign(
    null,
    Buffer.from(signatureBase, "utf8"),
    args.signingKey ?? developmentAppletPrivateKey(keyid),
  );
  return {
    "content-type": "application/json",
    "content-digest": contentDigest,
    "arkret-operation": selector,
    "source-service-id": args.sourceServiceId,
    "destination-service-id": args.destinationServiceId,
    "idempotency-key": args.idempotencyKey,
    "signature-input": `sig1=${signatureParams}`,
    signature: `sig1=:${signature.toString("base64")}:`,
  };
}

function developmentAppletPrivateKey(verificationMethod: string) {
  const seed = createHash("sha256")
    .update("coland:applet-service-key:")
    .update(verificationMethod)
    .digest();
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  return createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, seed]),
    format: "der",
    type: "pkcs8",
  });
}

function requireMockAppletRegistry(): string {
  const registryBase = mockAppletRegistryBaseUrl();
  test.skip(!registryBase, "mock-applet-registry not started for this run");
  if (!registryBase) {
    throw new Error("mock-applet-registry not started");
  }
  return registryBase;
}

async function signPackage(
  request: APIRequestContext,
  registryBase: string,
  data: Record<string, unknown>,
  options: { dropResponseAfterPersistence?: boolean } = {},
): Promise<SignedPackage> {
  const ghostNamespaceToken = typedId("operation").split(":").at(-1)!;
  const serviceSigningKey = generateWebvhKey();
  const versionTime = canonicalTimestamp();
  const servicePublicJwk = {
    crv: "Ed25519",
    kty: "OKP",
    x: serviceSigningKey.publicKey.toString("base64url"),
  };
  const built = buildWebvhGenesisEntry({
    baseUrl: colandBaseUrl(),
    localId: `applet-${typedId("operation").split(":").at(-1)}`,
    rootKey: generateWebvhKey(),
    nextRootKey: generateWebvhKey(),
    versionTime,
    document: (did) => ({
      "@context": ["https://www.w3.org/ns/did/v1"],
      id: did,
      verificationMethod: {
        [`${did}#applet-service-key`]: encodeEd25519PubkeyMultibase(serviceSigningKey.publicKey),
      },
      assertionMethod: [`${did}#applet-service-key`],
      updated: versionTime,
    }),
  });
  const botBuilt = await buildRealmActorIdentity(request,colandBaseUrl(),`applet-bot-${typedId("operation").split(":").at(-1)}`);
  const requestedWebhookAuth =
    data.webhook_signature_policy && typeof data.webhook_signature_policy === "object"
      ? (data.webhook_signature_policy as Record<string, unknown>)
      : {};
  const requestOptions = {
    // Only this durable, keyed fixture operation can safely retry a reset.
    headers: {
      "Idempotency-Key": typedId("operation"),
      ...(options.dropResponseAfterPersistence
        ? { "x-cotest-drop-sign-package-response": "1" }
        : {}),
    },
    maxRetries: 1,
    data: {
      ...data,
      requested_scopes: [...new Set([...(data.requested_scopes as string[] ?? data.requested_capabilities as string[] ?? data.capabilities as string[] ?? ["ak.message.create", "ak.applet.ghost.provision"]), "ak.applet.bot.provision"])],
      service_id: projectDidToCoreId(built.did),
      service_id_document: built.didDocument,
      service_id_method_version_evidence: {
        method: "did:webvh",
        version_id: built.versionId,
        version_created_at: versionTime,
        unversioned_refetch: false,
      },
      service_signing_public_jwk: servicePublicJwk,
      service_signing_private_jwk: serviceSigningKey.privateKey.export({
        format: "jwk",
      }),
      webhook_signature_policy: {
        kind: "http_message_signature",
        accepted_signature_algorithms: ["ed25519"],
        ...requestedWebhookAuth,
        key_ref: `${built.did}#applet-service-key`,
      },
    },
  };
  let response = await request.post(`${registryBase}/sign-package`, requestOptions);
  // The HTTPS proxy converts this deliberate upstream response loss to 502.
  // Replay the same durable request, including its identity and idempotency key.
  if (options.dropResponseAfterPersistence && response.status() === 502) {
    response = await request.post(`${registryBase}/sign-package`, requestOptions);
  }
  expect(response.status()).toBe(200);
  return {
    ...((await response.json()) as SignedPackage),
    service_id_operation: built,
    bot_actor_operation: botBuilt,
    ghost_namespace_token: ghostNamespaceToken,
    service_signing_private_key: serviceSigningKey.privateKey,
  };
}

// Deep-clone a controller-signed package and mutate its `applet_package` body
// WITHOUT re-sealing or re-signing, so the submitted bytes diverge from what the
// sealed `package_digest` / controller proof cover. Used by the COTEST-SEC-02
// production-mode signature negative tests.
function tamperSignedPackage(
  signed: SignedPackage,
  mutate: (appletPackage: SignedPackage["applet_package"]) => void,
): SignedPackage {
  const {
    service_signing_private_key: serviceSigningPrivateKey,
    ...wirePackage
  } = signed;
  const cloned = structuredClone(wirePackage) as SignedPackage;
  cloned.service_signing_private_key = serviceSigningPrivateKey;
  mutate(cloned.applet_package);
  return cloned;
}

async function installApplet(
  request: APIRequestContext,
  token: string,
  signed: SignedPackage,
  realmId: string,
  idempotencyKey: string,
  options: {
    commitDelayMs?: number;
    exerciseAuthoringKats?: boolean;
  } = {},
): Promise<AppletRegistration> {
  const result = await rawInstallApplet(
    request,
    token,
    signed,
    realmId,
    idempotencyKey,
    undefined,
    options,
  );
  const response = result.response;
  const responseText = await response.text();
  expect(response.status(), responseText).toBe(201);
  const installed = JSON.parse(responseText) as AppletInstallResponseBody;
  expect(installed).not.toHaveProperty("bot_actor_id");
  const bot = await provisionAppletBot(request,signed,realmId,idempotencyKey,options);
  // The registration is local fixture bookkeeping, not a provision wire DTO.
  // Preserve the actual response identity check before using the typed candidate.
  expect(bot.bot_actor_id).toEqual(botActorId(signed,realmId));
  return installRegistrationFromResponse(
    signed,
    realmId,
    installed,
    botActorId(signed,realmId),
    result.grantActionsById,
  );
}

type PreparedAppletInstall = {
  commitBody: Record<string, unknown>;
  grantActionsById: Map<string, string[]>;
};

type RawAppletInstallResult = {
  response: APIResponse;
  prepared?: PreparedAppletInstall;
  grantActionsById: Map<string, string[]>;
};

async function rawInstallApplet(
  request: APIRequestContext,
  token: string,
  signed: SignedPackage,
  realmId: string,
  idempotencyKey: string,
  prepared?: PreparedAppletInstall,
  options: {
    commitDelayMs?: number;
    exerciseAuthoringKats?: boolean;
  } = {},
): Promise<RawAppletInstallResult> {
  await publishAppletServiceIdDocument(request, signed);
  let resolved = prepared;
  if (!resolved) {
    const effectiveScope = { kind: "realm" as const, realm_id: realmId };
    const authoring = await prepareAppletInstallAuthoringBasis(
      request,
      token,
      signed,
      realmId,
      effectiveScope,
    );
    const previewUrl = `${colandBaseUrl()}/_arkret/self/applets/install/preview`;
    const preview = await request.fetch(previewUrl, {
      method: "POST",
      headers: {
        ...authHeaders(token, "POST", previewUrl),
        "content-type": "application/json",
      },
      data: canonicalJson({
        applet_package: signed.applet_package,
        authoring_request_basis: authoring.basis,
      }),
    });
    if (!preview.ok()) {
      return {
        response: preview,
        grantActionsById: new Map(),
      };
    }
    const previewOutcome = (await preview.json()) as Record<string, unknown>;
    expect(previewOutcome).not.toHaveProperty("authoring_request");
    const plan = previewOutcome.plan as Record<string, unknown>;
    if (!plan || typeof plan.plan_digest !== "string") throw new Error("Service install preview omitted plan digest");
    resolved = {
      commitBody: {
        applet_package: signed.applet_package,
        authoring_request_basis: authoring.basis,
        plan_digest: plan.plan_digest,
      },
      grantActionsById: authoring.grantActionsById,
    };
    expect(Object.keys(resolved.commitBody).sort()).toEqual([
      "applet_package",
      "authoring_request_basis",
      "plan_digest",
    ]);
  }
  const installUrl = `${colandBaseUrl()}/_arkret/self/applets/install`;
  if (options.exerciseAuthoringKats !== false) {
    const obsolete = { ...structuredClone(resolved.commitBody), managed_actor_bundle: {} };
    const rejected = await request.fetch(installUrl, { method: "POST", headers: {...authHeaders(token,"POST",installUrl),"content-type":"application/json","Idempotency-Key":`${idempotencyKey}-obsolete-bundle`},data:canonicalJson(obsolete)});
    expect(rejected.status()).toBe(422);
    expect(wireErrCode(await rejected.json())).toBe("schema_violation");
  }
  if (options.commitDelayMs) {
    await new Promise((resolve) => setTimeout(resolve, options.commitDelayMs));
  }
  const response = await request.fetch(installUrl, {
    method: "POST",
    headers: {
      ...authHeaders(token, "POST", installUrl),
      "content-type": "application/json",
      "Idempotency-Key": idempotencyKey,
    },
    data: canonicalJson(resolved.commitBody),
  });
  return {
    response,
    prepared: resolved,
    grantActionsById: resolved.grantActionsById,
  };
}

async function provisionAppletBot(request: APIRequestContext,signed: SignedPackage,realmId:string,idempotencyKey:string,options:{exerciseAuthoringKats?:boolean; botOperation?: RealmActorIdentity}): Promise<Record<string,unknown>> {
    const previewUrl=`${colandBaseUrl()}/_arkret/self/applets/${encodeURIComponent(signed.applet_package.applet_id)}/bots/provision/preview`;
    const previewBody={effective_scope:{kind:"realm",realm_id:realmId},service_id:signed.applet_package.service_id,request_id:`${idempotencyKey}-bot`,display_name:"Applet Bot"};
    const serviceHeaders=(body:Record<string,unknown>,targetUri:string,key:string)=>signedAppletTransactionHeaders({body,targetUri,sourceServiceId:signed.applet_package.service_id,destinationServiceId:colandServiceId(),idempotencyKey:key,keyId:appletProducerKeyRef(signed),signingKey:signed.service_signing_private_key});
    const preview=await request.post(previewUrl,{headers:serviceHeaders(previewBody,previewUrl,`${idempotencyKey}-bot-preview`),data:canonicalJson(previewBody)});
    expect(preview.status(),await preview.text()).toBe(200);
    const previewOutcome=await preview.json() as Record<string,unknown>;
    const authoringRequest = previewOutcome.authoring_request;
    if (!authoringRequest || typeof authoringRequest !== "object") {
      throw new Error(
        "Bot provision preview is missing its signed authoring request",
      );
    }
    const authorBaseUrl = String(signed.applet_package.base_url ?? "").replace(
      /\/$/,
      "",
    );
    const botOperation = options.botOperation ?? signed.bot_actor_operation;
    if (!botOperation) throw new Error("Independent Bot provision requires its own identity material");
    const material = await request.post(`${authorBaseUrl}/inspect/bot-authoring-material`, {
      data: {applet_id:signed.applet_package.applet_id,effective_scope:previewBody.effective_scope,request_id:previewBody.request_id,
        material:{inception:{did:botOperation.did,scid:botOperation.scid,versionId:botOperation.versionId,entry:botOperation.entry,didDocument:botOperation.didDocument},control_seed_b64url:botOperation.control_seed_b64url,request_id:previewBody.request_id}},
    });
    expect(material.status(), await material.text()).toBe(200);
    const authorRequestOptions = {
      headers: { "content-type": "application/json" },
      data: canonicalJson({ authoring_request: authoringRequest }),
    };
    if (options.exerciseAuthoringKats !== false) {
      try {
        const rotateStationTrust = await request.post(
          `${authorBaseUrl}/inspect/station-key-current`,
          { data: { rotated: true } },
        );
        expect(rotateStationTrust.status()).toBe(200);
        const staleButCryptographicallyValid = await request.post(
          `${authorBaseUrl}/_arkret/edge/applet/managed-actors/author`,
          authorRequestOptions,
        );
        const staleTrustBody = await staleButCryptographicallyValid.json();
        expect(staleButCryptographicallyValid.status(), JSON.stringify(staleTrustBody)).toBeGreaterThanOrEqual(400);
        expect(staleTrustBody.error, JSON.stringify(staleTrustBody)).toBe(
          "authoring_request_proof_invalid",
        );
      } finally {
        const restoreStationTrust = await request.post(
          `${authorBaseUrl}/inspect/station-key-current`,
          { data: { rotated: false } },
        );
        expect(restoreStationTrust.status()).toBe(200);
      }
      const wrongTarget = structuredClone(authoringRequest) as Record<
        string,
        unknown
      >;
      const alternatePrincipalKey = generateWebvhKey();
      const alternatePrincipalDid = "did:web:wrong-principal.example";
      (
        wrongTarget.basis as Record<string, unknown>
      ).target_station_id = projectDidToCoreId(alternatePrincipalDid);
      const wrongTargetProof = wrongTarget.proof as Record<string, unknown>;
      wrongTargetProof.verification_method = `${alternatePrincipalDid}#notary-key`;
      wrongTargetProof.payload_digest = canonicalHash(
        authoringRequestUnsigned(wrongTarget),
      );
      const wrongTargetBinding = authoringProofBinding(
        wrongTargetProof,
        "ak.applet_managed_actor_authoring_request_proof.v1",
      );
      wrongTargetProof.jws = detachedJws(
        wrongTargetBinding,
        alternatePrincipalKey.privateKey,
      );
      expect(
        verifyDetachedJws(
          String(wrongTargetProof.jws),
          wrongTargetBinding,
          createPublicKey(alternatePrincipalKey.privateKey),
        ),
      ).toBe(true);
      const wrongTargetResponse = await request.post(
        `${authorBaseUrl}/_arkret/edge/applet/managed-actors/author`,
        {
          headers: { "content-type": "application/json" },
          data: canonicalJson({ authoring_request: wrongTarget }),
        },
      );
      expect(wrongTargetResponse.status()).toBe(400);
      expect((await wrongTargetResponse.json()).error).toBe(
        "authoring_request_coordinate_mismatch",
      );
      const nestedUnknown = structuredClone(authoringRequest) as Record<
        string,
        unknown
      >;
      const nestedUnknownBasis = nestedUnknown.basis as Record<string, unknown>;
      nestedUnknownBasis.legacy = true;
      const nestedUnknownResponse = await request.post(
        `${authorBaseUrl}/_arkret/edge/applet/managed-actors/author`,
        {
          headers: { "content-type": "application/json" },
          data: canonicalJson({ authoring_request: nestedUnknown }),
        },
      );
      expect(nestedUnknownResponse.status()).toBe(400);
      expect((await nestedUnknownResponse.json()).error).toBe(
        "authoring_request_coordinate_mismatch",
      );

      const invertedWindow = structuredClone(authoringRequest) as Record<
        string,
        unknown
      >;
      invertedWindow.issued_at = canonicalTimestamp(
        new Date(
          Date.parse(String(invertedWindow.expires_at)) + 1_000,
        ),
      );
      const invertedWindowResponse = await request.post(
        `${authorBaseUrl}/_arkret/edge/applet/managed-actors/author`,
        {
          headers: { "content-type": "application/json" },
          data: canonicalJson({ authoring_request: invertedWindow }),
        },
      );
      expect(invertedWindowResponse.status()).toBe(410);
      expect((await invertedWindowResponse.json()).error).toBe(
        "authoring_request_expired",
      );

      const untrustedStation = structuredClone(
        authoringRequest,
      ) as Record<string, unknown>;
      (untrustedStation.proof as Record<string, unknown>).jws =
        "eyJhbGciOiJFZDI1NTE5In0..dGFtcGVyZWQ";
      const untrustedStationResponse = await request.post(
        `${authorBaseUrl}/_arkret/edge/applet/managed-actors/author`,
        {
          headers: { "content-type": "application/json" },
          data: canonicalJson({ authoring_request: untrustedStation }),
        },
      );
      expect(untrustedStationResponse.status()).toBe(400);
      expect((await untrustedStationResponse.json()).error).toBe(
        "authoring_request_proof_invalid",
      );
    }

    const exerciseAuthoringKats = options.exerciseAuthoringKats !== false;
    const authoredRequests = exerciseAuthoringKats
      ? await Promise.all([
          request.post(
            `${authorBaseUrl}/_arkret/edge/applet/managed-actors/author`,
            authorRequestOptions,
          ),
          request.post(
            `${authorBaseUrl}/_arkret/edge/applet/managed-actors/author`,
            authorRequestOptions,
          ),
        ])
      : [
          await request.post(
            `${authorBaseUrl}/_arkret/edge/applet/managed-actors/author`,
            authorRequestOptions,
          ),
        ];
    const authored = authoredRequests[0];
    const authoredText = await authored.text();
    if (!authored.ok()) {
      throw new Error(
        `Bot provision authoring returned ${authored.status()}: ${authoredText}`,
      );
    }
    const authorOutcome = JSON.parse(authoredText) as Record<string, unknown>;
    if (exerciseAuthoringKats) {
      const concurrentReplay = authoredRequests[1];
      expect(concurrentReplay.status()).toBe(200);
      expect(canonicalJson(await concurrentReplay.json())).toBe(
        canonicalJson(authorOutcome),
      );
      const reloaded = await request.post(
        `${authorBaseUrl}/inspect/authoring-reload`,
      );
      expect(reloaded.status()).toBe(200);
      const replayed = await request.post(
        `${authorBaseUrl}/_arkret/edge/applet/managed-actors/author`,
        {
          headers: { "content-type": "application/json" },
          data: canonicalJson({ authoring_request: authoringRequest }),
        },
      );
      expect(replayed.status()).toBe(200);
      expect(canonicalJson(await replayed.json())).toBe(
        canonicalJson(authorOutcome),
      );
    }
    const createEvent = authorOutcome.create_event as Record<string,unknown>;
    expect(Object.keys(authorOutcome)).toEqual(["create_event"]);
    expect(createEvent.kind).toBe("ak.realm.actor.create");
    expect(createEvent.scope_ref).toEqual({kind:"realm_control",realm_id:realmId});
    expect((createEvent.payload as Record<string,unknown>).actor_id).toEqual(managedActorId(botOperation,realmId));
    const commit = await submitManagedActorCreation(request,signed,createEvent,`${idempotencyKey}-bot-create`);
    const creationRef={event_id:createEvent.event_id,commit_id:commit.commit_id,stream_ref:commit.stream_ref,stream_position:commit.stream_position};
    if (exerciseAuthoringKats) {
      const replay = await submitManagedActorCreation(request,signed,createEvent,`${idempotencyKey}-bot-create`);
      expect(replay).toEqual(commit);
      // Retired aggregate carrier cannot be smuggled into current Event admission.
      const targetUri=`${colandBaseUrl()}/_arkret/self/events`;
      const obsolete={event:createEvent,managed_actor_bundle:{}};
      const rejected=await request.post(targetUri,{headers:serviceHeaders(obsolete,targetUri,`${idempotencyKey}-obsolete`),data:canonicalJson(obsolete)});
      expect(rejected.status(),await rejected.text()).toBe(422);
      expect(wireErrCode(await rejected.json())).toBe("schema_violation");
    }
    return {bot_actor_id:managedActorId(botOperation,realmId),creation_ref:creationRef,create_event:createEvent};
}

async function prepareAppletInstallAuthoringBasis(
  request: APIRequestContext,
  token: string,
  signed: SignedPackage,
  realmId: string,
  effectiveScope: CapabilityGrantObject["resources"][number],
  mutateRegistrationManifest?: (
    manifest: Record<string, unknown>,
  ) => void,
): Promise<{
  basis: Record<string, unknown>;
  grantActionsById: Map<string, string[]>;
}> {
  const actorId = await currentActorIdApi(request, token);
  await discoverRealmAuthorityRootRef(request, token, realmId);
  const registrationPayload = appletRegistrationPayload(signed);
  const registrationManifest = registrationPayload.manifest;
  if (
    !registrationManifest ||
    typeof registrationManifest !== "object" ||
    Array.isArray(registrationManifest)
  ) {
    throw new Error("Applet registration payload has no manifest");
  }
  mutateRegistrationManifest?.(
    registrationManifest as Record<string, unknown>,
  );
  const approvedActions = Array.from(
    new Set(signed.applet_package.requested_scopes),
  );
  if (approvedActions.length === 0) {
    throw new Error("Applet install plan approved no capability actions");
  }

  const createdAt = canonicalTimestamp();
  const registrationEvent = signedEventEnvelope({
    actorId,
    realmId,
    kind: "ak.applet.registration",
    createdAt,
    scopeRef: effectiveScope,
    payload: registrationPayload as Record<string, unknown>,
  });
  const registrationEventId = registrationEvent.event_id;
  if (typeof registrationEventId !== "string") {
    throw new Error(
      "Prepared Applet registration Event has an invalid actor frontier",
    );
  }

  const capabilityGrantEvents: Array<Record<string, unknown>> = [];
  const grantActionsById = new Map<string, string[]>();
  for (const [offset, action] of approvedActions.entries()) {
    const unsignedGrant: Pick<CapabilityGrantObject,
      "schema" | "realm_id" | "issuer_id" | "subject" | "actions" |
      "resources" | "constraints" | "issued_at" | "issuer_authority_refs"
    > = {
      schema: "ak.schema.capability.v1",
      realm_id: realmId,
      issuer_id: accountActorId(actorId),
      subject: serviceActorId(signed.applet_package.service_id),
      actions: [action],
      resources: [effectiveScope],
      constraints: [
        {constraint_kind:"authority_control",effect:"allow",evaluation_class:"grant_local",max_authority_depth:0,authority_regrant_allowed:false,allowed_managed_actor_roles:["bot","ghost"]},
        {
          constraint_kind: "authority_control",
          constraint_subkind: "applet_authority",
          effect: "allow",
          evaluation_class: "grant_local",
          applet_id: signed.applet_package.applet_id,
          executed_by: serviceActorId(signed.applet_package.service_id),
          registration_epoch: signed.applet_package.registration_epoch,
        },
        {
          constraint_kind: "temporal",
          constraint_subkind: "window",
          effect: "allow",
          evaluation_class: "stateless",
          not_before: createdAt,
          expires_at: canonicalTimestamp(
            new Date(Date.parse(createdAt) + 24 * 60 * 60 * 1000),
          ),
        },
      ],
      issued_at: createdAt,
      issuer_authority_refs: [
        {
          kind: "realm_root",
          realm_id: realmId,
          authority_event_ref: realmAuthorityRootRef(undefined, realmId)!,
          authority_generation: "0",
        },
      ],
    };
    // The grant body is closed and carries no inner proof; the Event envelope
    // proof is the sole durable issuer signature.
    const grant = unsignedGrant;
    const event = signedEventEnvelope({
      actorId,
      realmId,
      kind: "ak.capability.grant",
      createdAt,
      scopeRef: effectiveScope,
      payload: {
        grant,
      },
    });
    const grantId = retypeEventDerivedId(String(event.event_id), "grant");
    capabilityGrantEvents.push(event);
    grantActionsById.set(grantId, [action]);
  }

  const basis: Record<string, unknown> = {
    schema: "ak.schema.applet_install_authoring_request_basis.v1",
    purpose: "install_service",
    target_station_id: colandServiceId(),
    install_actor_id: accountActorId(actorId),
    applet_id: signed.applet_package.applet_id,
    service_id: signed.applet_package.service_id,
    package_digest: signed.applet_package.package_digest,
    effective_scope: effectiveScope,
    approval_request: {
      approve_actions: signed.applet_package.requested_scopes,
      ghost_actor_mode: "policy_declared",
      delegated_native_actors_allowed: false,
      e2ee_join_allowed: false,
      widget_allowed: false,
    },
    actor_policy: {
      ghost_actor_mode: "policy_declared",
    },
    e2ee_policy: { mls_join_allowed: false },
    widget_policy: { widget_allowed: false },
    registration_event: registrationEvent,
    capability_grant_events: capabilityGrantEvents,
  };
  return { basis, grantActionsById };
}

function appletRegistrationPayload(
  signed: SignedPackage,
): Record<string, unknown> {
  const pkg = signed.applet_package;
  const operation = signed.service_id_operation;
  const signingKey = signed.service_signing_private_key;
  if (!operation || !signingKey) {
    throw new Error(
      "Applet registration Event requires the formal service DID operation and signing key",
    );
  }
  const versionTime = operation.didDocument.updated;
  if (typeof versionTime !== "string") {
    throw new Error("Applet service DID document has no version timestamp");
  }
  const webhookAuth = pkg.webhook_signature_policy as Record<string, unknown> | undefined;
  const verificationMethod = webhookAuth?.key_ref;
  if (typeof verificationMethod !== "string") {
    throw new Error("Applet package webhook auth has no verification method");
  }
  const verificationMethods = operation.didDocument.verificationMethod as Record<string, string>;
  const publicKeyMaterial = verificationMethods[verificationMethod];
  if (typeof publicKeyMaterial !== "string") {
    throw new Error("Applet service DID document has no webhook signing key");
  }
  const manifest: Record<string, unknown> = {
    claimed_profiles: pkg.claimed_profiles,
    limits: pkg.limits,
    ghost_policy: pkg.ghost_policy,
    delegation_policy: pkg.delegation_policy,
    e2ee_policy: pkg.e2ee_policy,
    registration_epoch_evidence: {
      did: operation.did,
      document_digest: cotestWire<string>("did-document-digest", operation.didDocument),
      method_version_evidence: {
        method: "did:webvh",
        version_id: operation.versionId,
        version_created_at: versionTime,
        unversioned_refetch: false,
      },
      accepted_signing_keys: [
        {
          key_ref: verificationMethod,
          public_key_digest: `sha256:${createHash("sha256").update(publicKeyMaterial).digest("hex")}`,
        },
      ],
    },
  };
  if (pkg.widget !== undefined) manifest.widget = pkg.widget;
  return {
    applet_id: pkg.applet_id,
    service_id: pkg.service_id,
    expected_commit_id: null,
    controller_principal_id: pkg.controller_principal_id,
    base_url: pkg.base_url,
    claimed_profiles: pkg.claimed_profiles,
    protocols: pkg.protocols,
    namespaces: pkg.namespaces,
    receive_events: pkg.receive_events,
    receive_signals: pkg.receive_signals,
    rate_limited: pkg.rate_limited,
    requested_scopes: pkg.requested_scopes,
    registration_epoch: pkg.registration_epoch,
    webhook_signature_policy: pkg.webhook_signature_policy,
    manifest,
    proof: pkg.proof,
    created_at: pkg.created_at,
  };
}

function registrationManifestFromBasis(
  basis: Record<string, unknown>,
): Record<string, unknown> {
  const registrationEvent = basis.registration_event as
    | Record<string, unknown>
    | undefined;
  const payload = registrationEvent?.payload as
    | Record<string, unknown>
    | undefined;
  const manifest = payload?.manifest as Record<string, unknown> | undefined;
  const evidence = manifest?.registration_epoch_evidence;
  if (
    !manifest ||
    !evidence ||
    typeof evidence !== "object" ||
    Array.isArray(evidence)
  ) {
    throw new Error(
      "Prepared registration Event has no registration epoch evidence",
    );
  }
  return manifest;
}


function requiredAppletServiceDid(signed: SignedPackage): string {
  const did = signed.service_id_operation?.did;
  if (!did) {
    throw new Error("Applet service proof requires the formal service DID operation");
  }
  return did;
}

async function buildGhostManagedActorCreation(args: {
  request: APIRequestContext;
  token: string;
  signed: SignedPackage;
  registration: AppletRegistration;
  realmId: string;
  ghostBuilt: RealmActorIdentity;
  externalUser: { id: string; display_name?: string };
  /// EventId of the exact active Applet registration
  /// (applet-managed-actor.schema.json `registration_ref`).
  registrationRef: string;
}) {
  const externalRef = {
    protocol: "bridge",
    instance_id: "joint-e2e",
    external_id: args.externalUser.id,
  };
  const targetUri = `${colandBaseUrl()}/_arkret/self/applets/${encodeURIComponent(args.registration.applet_id)}/ghosts/provision/preview`;
  const previewBody = {
    effective_scope: {kind:"realm",realm_id:args.realmId},
    external_ref: externalRef,
    display_name: args.externalUser.display_name ?? args.externalUser.id,
  };
  const preview = await args.request.post(targetUri, {
    headers: signedAppletTransactionHeaders({
      body: previewBody,
      targetUri,
      sourceServiceId: args.signed.applet_package.service_id,
      destinationServiceId: colandServiceId(),
      keyId: `${requiredAppletServiceDid(args.signed)}#applet-service-key`,
      signingKey: args.signed.service_signing_private_key,
      idempotencyKey: `ghost-preview-${args.externalUser.id}`,
    }),
    data: canonicalJson(previewBody),
  });
  expect(preview.status(), await preview.text()).toBe(200);
  const { authoring_request: authoringRequest } = await preview.json();
  const registryBase = String(args.signed.applet_package.base_url).replace(/\/$/, "");
  const material = await args.request.post(`${registryBase}/inspect/ghost-authoring-material`, {
    data: {
      applet_id: args.registration.applet_id,
      external_ref: externalRef,
      effective_scope:previewBody.effective_scope,
      material: {
        inception:{did:args.ghostBuilt.did,scid:args.ghostBuilt.scid,versionId:args.ghostBuilt.versionId,entry:args.ghostBuilt.entry,didDocument:args.ghostBuilt.didDocument},
        control_seed_b64url:args.ghostBuilt.control_seed_b64url,
        request_id:typedId("operation").split(":").at(-1)!,
      },
    },
  });
  expect(material.status()).toBe(200);
  const authored = await args.request.post(`${registryBase}/_arkret/edge/applet/managed-actors/author`, {
    data: { authoring_request: authoringRequest },
  });
  expect(authored.status(), await authored.text()).toBe(200);
  const outcome = await authored.json();
  return {
    authoring_request: authoringRequest,
    create_event: outcome.create_event as Record<string, unknown>,
    ghost_actor_did: args.ghostBuilt.did,
    external_ref: externalRef,
  };
}

async function publishAppletServiceIdDocument(
  request: APIRequestContext,
  signed: SignedPackage,
): Promise<void> {
  if (!signed.service_id_operation) {
    return;
  }
  await submitPrincipalGenesisEntry(
    request,
    colandBaseUrl(),
    signed.service_id_operation,
  );
}

function installRegistrationFromResponse(
  signed: SignedPackage,
  realmId: string,
  response: AppletInstallResponseBody,
  acceptedBotActorId: ActorId,
  grantActionsById: Map<string, string[]>,
): AppletRegistration {
  if (acceptedBotActorId.kind !== "realm") {
    throw new Error("The local registration fixture requires its Realm candidate");
  }
  expect(acceptedBotActorId).toEqual(botActorId(signed,realmId));
  const capabilityGrantRefs = Array.isArray(response.capability_grant_refs)
    ? response.capability_grant_refs.map(String)
    : [];
  expect(new Set(capabilityGrantRefs)).toEqual(
    new Set(grantActionsById.keys()),
  );
  // applet-install-operations.schema.json#/$defs/applet_install_response_body:
  // `registration_event_ref` is a bare EventId, not a CommittedEventRef.
  expect(
    response.registration_event_ref,
    JSON.stringify(response.registration_event_ref),
  ).toEqual(expect.stringMatching(/^ak:event:/));
  return {
    applet_id: String(response.applet_id),
    bot_actor_id: acceptedBotActorId,
    portal_realm_id: realmId,
    namespace:
      signed.applet_package.namespaces?.handles?.[0]?.pattern ??
      signed.applet_package.applet_id,
    status: String(response.effective_status),
    registration_event_ref: String(response.registration_event_ref),
    capability_grants: capabilityGrantRefs.map((grantRef) => ({
      grant_ref: grantRef,
      actions: grantActionsById.get(grantRef) ?? [],
    })),
  };
}

function typedAppletId(): string {
  return typedId("operation").replace("ak:operation:", "ak:applet:");
}

function detachedJws(
  binding: Record<string, unknown>,
  signingKey: KeyObject,
): string {
  const protectedHeader = Buffer.from('{"alg":"Ed25519"}', "utf8").toString(
    "base64url",
  );
  const signingInput = `${protectedHeader}.${Buffer.from(
    canonicalJson(binding),
    "utf8",
  ).toString("base64url")}`;
  const signature = sign(
    null,
    Buffer.from(signingInput, "utf8"),
    signingKey,
  ).toString("base64url");
  return `${protectedHeader}..${signature}`;
}


function canonicalHash(value: unknown): string {
  return `sha256:${createHash("sha256").update(canonicalJson(value)).digest("hex")}`;
}

function authoringRequestUnsigned(
  request: Record<string, unknown>,
): Record<string, unknown> {
  // The request proof binds the closed authoring request without its proof
  // member; managed creation has no installation plan digest.
  const { proof: _proof, ...unsigned } = request;
  return unsigned;
}

function authoringProofBinding(
  proof: Record<string, unknown>,
  context: string,
): Record<string, unknown> {
  return {
    context,
    payload_digest: proof.payload_digest,
    verification_method: proof.verification_method,
    created_at: proof.created_at,
    audience_id: proof.audience_id,
  };
}

function verifyDetachedJws(
  jws: string,
  binding: Record<string, unknown>,
  publicKey: KeyObject,
): boolean {
  const [protectedHeader, payload, signature] = jws.split(".");
  if (!protectedHeader || payload !== "" || !signature) return false;
  const signingInput = `${protectedHeader}.${Buffer.from(
    canonicalJson(binding),
    "utf8",
  ).toString("base64url")}`;
  return verify(
    null,
    Buffer.from(signingInput, "utf8"),
    publicKey,
    Buffer.from(signature, "base64url"),
  );
}

function appletEventProof(
  verificationMethod: string,
  event: Record<string, unknown>,
  signingKey?: KeyObject,
): Record<string, unknown> {
  // `event.actor_id` is the projected core id; the proof binds to the authoring
  // DID, which is the DID URL prefix of the bot's verification method.
  const signingSeedB64url = signingKey?.export({ format: "jwk" }).d;
  return sdkEventEnvelopeProof({
    actorDid: verificationMethod.split("#", 1)[0]!,
    event,
    verificationMethod,
    createdAt: canonicalEventTimestamp(),
    signingSeedB64url,
  });
}

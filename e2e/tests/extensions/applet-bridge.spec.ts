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
  /// `applet_install_response_body.registration_event_id`: the bare EventId of the
  /// accepted registration (applet-install-operations.schema.json).
  registration_event_id: string;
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
        member_actor_id: ActorId;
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
        member_actor_id: intent.member_actor_id,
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
  const materialUrl = `${colandBaseUrl()}/_arkret/edge/applets/${encodeURIComponent(signed.applet_package.applet_id)}/authority-material/resolve`;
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
    expect(uint64Value(current.governance_generation)).toBeGreaterThanOrEqual(0n);
    expect(current.effective_stream_head.stream_ref).toEqual(effectiveScope);
    expect(current.current_state).not.toHaveProperty("source_stream_ref");
    expect(current.current_state.selector.kind).toBe("capability_grant");
    expect(current.current_state.revision.stream_position).toBeLessThanOrEqual(current.effective_stream_head.stream_position);
  }
  const parents = material.grant_events.map(({event,commit})=> {
    expect(event.scope_ref).toEqual(effectiveScope);
    expect(commit.event_id).toBe(event.event_id);
    expect(parentIds).toContain(retypeEventDerivedId(event.event_id,"grant"));
    return event as Record<string,unknown>;
  });
  const expiries=parents.flatMap(parent=> ((parent.payload as {grant:CapabilityGrantObject}).grant.constraints ?? []).flatMap(c=>c.constraint_kind==="temporal" && "expires_at" in c && typeof c.expires_at==="string" ? [c.expires_at] : []));
  const createdAt=canonicalTimestamp();
  const grant: Pick<CapabilityGrantObject,"schema"|"realm_id"|"issuer_actor_id"|"subject"|"actions"|"resources"|"constraints"|"issued_at"|"issuer_authority_refs">={
    schema:"ak.schema.capability.v1",realm_id:realmId,issuer_actor_id:service,subject:actorId,actions,resources:[effectiveScope],issued_at:createdAt,
    issuer_authority_refs:[...new Set(parents.map(event=>retypeEventDerivedId(String(event.event_id),"grant")))].map(grant_id=>({kind:"grant" as const,grant_id})),
    constraints:[
      {constraint_kind:"authority_control",effect:"allow",max_authority_depth:0,authority_regrant_allowed:false},
      {constraint_kind:"authority_control",constraint_subkind:"applet_authority",effect:"allow",applet_id:signed.applet_package.applet_id,executed_by:actorId,registration_epoch:signed.applet_package.registration_epoch},
      ...(expiries.length ? [{constraint_kind:"temporal" as const,constraint_subkind:"window" as const,effect:"allow" as const,not_before:createdAt,expires_at:expiries.sort()[0]}] : []),
    ],
  };
  const unsigned={actor_id:service,kind:"ak.capability.grant",created_at:canonicalEventTimestamp(),scope_ref:effectiveScope,applet_id:signed.applet_package.applet_id,authorization_ref:parentIds[0],payload:{grant}};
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
  const targetUri = `${colandBaseUrl()}/_arkret/edge/applets/transactions`;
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
  expect(outcome.commit).toMatchObject({event_id:event.event_id,stream_ref:event.scope_ref});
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
    payload:{realm_id:args.realmId,member_actor_id:args.actorId,membership:"join"},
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
  test("AC browser installation, revoke and Bot audit retain exact originals and isolate Realms", async ({ browser, request }, testInfo) => {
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
      const registration_epoch_evidence = (appletRegistrationPayload(signed).manifest as Record<string,unknown>).registration_epoch_evidence;
      await client.gotoTimelineRealm(realm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const panel = client.page.locator(".applets-panel");
      await expect(client.page.locator(".connection-status .sync-cursor")).toContainText("ak:cursor:", { timeout: 90_000 });
      await panel.locator(".applet-install-button").click();
      const manifestInput = panel.locator(".applet-install-manifest-input").locator("textarea,input");
      const tampered = { ...signed.applet_package, rate_limited: !signed.applet_package.rate_limited };
      await manifestInput.fill(canonicalJson({ applet_package: tampered, registration_epoch_evidence }));
      await expect(panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox")).not.toBeChecked();
      await panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox").check();
      await expect(panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox")).toBeChecked();
      await panel.locator(".applet-install-verify-button").click();
      await expect(panel.locator(".applet-install-status")).toContainText(/failed|失败|invalid|无效/i, { timeout: 60_000 });
      await expect(panel.locator(".applet-install-confirm-button")).toBeDisabled();
      await expect(panel.locator(".applet-audit-record")).toHaveCount(0);
      await manifestInput.fill(canonicalJson({ applet_package: signed.applet_package, registration_epoch_evidence }));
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
      expect(installed.widget_policy_event_id).toBeNull();
      expect(installed.effective_status).toBe("partially_installed");
      expect(installed.capability_grant_ids).toHaveLength(1);
      await expect(panel.locator(".applet-audit-resume")).toHaveCount(0);
      await panel.locator(".applet-audit-refresh").click();
      await expect(panel.locator(".applet-audit-record")).toContainText(installed.registration_event_id, { timeout: 60_000 });
      for (const grant of installed.capability_grant_ids) await expect(panel.locator(".applet-audit-record")).toContainText(grant);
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
      await testInfo.attach("exact-request-recovery", { body: JSON.stringify({ realm, otherRealm, applet_id: installed.applet_id, service_id: installed.service_id, requested_scopes: signed.applet_package.requested_scopes, approved_actions: ["ak.applet.bridge_error"], registration_event_id: installed.registration_event_id, capability_grant_ids: installed.capability_grant_ids, operation_id: revoked.operation_id, revoke_key: revokeKey, revoked_refs: revoked.revoked_refs }, null, 2), contentType: "application/json" });

      const actorRealm = await client.createRealm({ title: `AC actors ${stamp}`, discoverability: "listed", historyAccess: "since_join", mlsActivated: false });
      const actorSigned = await signPackage(request, requireMockAppletRegistry(), {
        package_id: `package:ac-actors:${stamp}`, namespace: `ac.actors.${stamp}`,
        capabilities: ["ak.applet.bot.provision"],
      });
      const actorRegistration = await installApplet(request, token, actorSigned, actorRealm, `ac-actors-${stamp}`, { exerciseAuthoringKats: false });
      await client.gotoTimelineRealm(actorRealm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const actorRecord = panel.locator(".applet-audit-record").filter({ hasText: actorRegistration.applet_id });
      await expect(actorRecord).toHaveCount(1, { timeout: 60_000 });
      await actorRecord.locator(".applet-audit-refresh").click();
      await expect(actorRecord.locator(".applet-audit-line").filter({ hasText: /Bot \/ Ghost manager binding|Bot／Ghost 管理绑定/ })).toContainText(/Unconfirmed|不可确认/);
      const probePrivateMaterial = async (expectedStatus: number) => {
        const url = `${colandBaseUrl()}/_arkret/self/realm-actors/material/resolve`;
        const body = { material_kind: "current" as const, actor_id: actorRegistration.bot_actor_id,
          request_nonce: randomBytes(32).toString("base64url"),
          selectors: [{ kind: "realm_actor_manager", actor_id: actorRegistration.bot_actor_id }] };
        const response = await request.post(url, { headers: { ...authHeaders(token, "POST", url), "content-type": "application/json" }, data: canonicalJson(body) });
        expect(response.status(), await response.text()).toBe(expectedStatus);
        const outcome = await response.json();
        if (expectedStatus === 200) {
          expect(outcome.material_kind).toBe(body.material_kind);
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
      const auditGrant: Pick<CapabilityGrantObject, "schema" | "realm_id" | "issuer_actor_id" | "subject" | "actions" | "resources" | "constraints" | "issued_at" | "issuer_authority_refs"> = {
        schema: "ak.schema.capability.v1", realm_id: actorRealm,
        issuer_actor_id: accountActorId(user.id), subject: accountActorId(user.id),
        actions: ["ak.realm.actor.audit"],
        resources: [{ kind: "realm_actor", actor_id: actorRegistration.bot_actor_id }],
        constraints: [], issued_at: auditIssuedAt,
        issuer_authority_refs: [{ kind: "realm_root", realm_id: actorRealm, authority_event_id: auditRoot!, authority_generation: "0" }],
      };
      const auditGrantEvent = signedEventEnvelope({ actorId: user.id, realmId: actorRealm, kind: "ak.capability.grant", createdAt: auditIssuedAt, payload: { grant: auditGrant } });
      const auditGrantOutcome = await submitSignedEventApi(request, token, auditGrantEvent);
      const auditGrantCommit = auditGrantOutcome.commit as Record<string, unknown>;
      expect(typeof auditGrantCommit.commit_id).toBe("string");
      await probePrivateMaterial(200);
      const botPrincipal = actorRegistration.bot_actor_id.realm_actor_id.principal_id;
      await expect.poll(async () => {
        const text = await actorRecord.innerText();
        if (text.includes(botPrincipal) && text.includes(actorRegistration.registration_event_id)) return true;
        const refresh = actorRecord.locator(".applet-audit-refresh");
        if (await refresh.isEnabled()) await refresh.click();
        return false;
      }, { timeout: 90_000, intervals: [1_000, 2_000] }).toBe(true);
      const roles = actorRecord.locator(".applet-audit-line").filter({ hasText: /Actor registration basis|主体注册依据/ });
      await expect(roles).toHaveCount(1);
      await expect(roles.filter({ hasText: / · bot · / })).toHaveCount(1);
      const gates = actorRecord.locator(".applet-audit-line").filter({ hasText: /Actor status gate|主体状态门/ });
      await expect(gates).toHaveCount(2);
      await expect(gates).toContainText(["active", "active"]);
      await client.page.screenshot({ path: testInfo.outputPath("applet-audit-actors.png"), fullPage: true });
      await testInfo.attach("accepted-realm-actor-audit", { body: JSON.stringify({ realm_id: actorRealm, applet_id: actorRegistration.applet_id,
        service_id: actorSigned.applet_package.service_id, registration_event_id: actorRegistration.registration_event_id,
        audit_grant_ref: retypeEventDerivedId(String(auditGrantEvent.event_id), "grant"),
        bot_actor_id: actorRegistration.bot_actor_id }, null, 2), contentType: "application/json" });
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

  test("AC lightweight Ghost creation returns the exact realm_control audit reference", async ({ request }) => {
    // realm-actors.md §§3.1 and 8.2
    const stamp = Date.now();
    const admin = uniqueUser(`ghost-audit-${stamp}`);
    await ensureRegistered(request, admin);
    const token = await issueUserSession(request, admin);
    const realmId = await createRealmApi(request, token, {
      title: `Ghost audit ${stamp}`, ownerId: admin.id, mls_activated: false,
    });
    const signed = await signPackage(request, requireMockAppletRegistry(), {
      package_id: `package:ghost-audit:${stamp}`, namespace: `ghost.audit.${stamp}`,
      capabilities: ["ak.realm.ghost.create"],
    });
    await discoverRealmAuthorityRootRef(request, token, realmId);
    const issuer = accountActorId(admin.id);
    const root = { kind: "realm_root" as const, realm_id: realmId,
      authority_event_id: realmAuthorityRootRef(undefined, realmId)!, authority_generation: "0" };
    const createGrant = async (
      action: string, resource: CapabilityGrantObject["resources"][number],
    ) => {
      const issuedAt = canonicalTimestamp();
      const event = signedEventEnvelope({
        actorId: admin.id, realmId, kind: "ak.capability.grant", createdAt: issuedAt,
        payload: { grant: {
          schema: "ak.schema.capability.v1", realm_id: realmId, issuer_actor_id: issuer, subject: issuer,
          actions: [action], resources: [resource],
          constraints: action === "ak.realm.admin" ? [{
            constraint_kind: "authority_control", effect: "allow", max_authority_depth: 1, authority_regrant_allowed: true,
          }] : [],
          issued_at: issuedAt,
          issuer_authority_refs: [root],
        } },
      });
      const accepted = await submitSignedEventApi(request, token, event);
      return {
        grantId: retypeEventDerivedId(String(event.event_id), "grant"),
        commit: accepted.commit as Record<string, unknown>,
      };
    };
    const adminGrant = await createGrant("ak.realm.admin", { kind: "realm", realm_id: realmId });
    const ghostExternalNamespace = { protocol: "bridge", instance_id: "joint-e2e" };
    const installed = await rawInstallApplet(request, token, signed, realmId, `ghost-install-${stamp}`, undefined, {
      ghostAuthority: { namespace: ghostExternalNamespace, adminGrantId: adminGrant.grantId },
    });
    expect(installed.response.status(), await installed.response.text()).toBe(201);
    const registration = await installed.response.json();
    const ghostGrants = (registration.capability_grant_ids as string[])
      .filter(ref => installed.grantActionsById.get(ref)?.includes("ak.realm.ghost.create"));
    expect(ghostGrants).toHaveLength(1);
    const [authorizationRef] = ghostGrants;
    expect(authorizationRef).toMatch(/^ak:grant:/);

    const sourceServiceId = signed.applet_package.service_id;
    const appletId = signed.applet_package.applet_id;
    const streamRef = { kind: "realm_control", realm_id: realmId };
    const original = {
      kind: "ak.realm.ghost.create",
      actor_id: serviceActorId(sourceServiceId),
      scope_ref: streamRef,
      created_at: canonicalEventTimestamp(),
      applet_id: appletId,
      authorization_ref: authorizationRef,
      payload: {
        applet_id: appletId,
        authorization_ref: authorizationRef,
        external_ref: { ...ghostExternalNamespace, external_user_id: `ghost-${stamp}` },
        display_name: "AC Ghost",
      },
    };
    const keyId = appletProducerKeyRef(signed);
    const ghostTransaction = (draft: typeof original) => {
      const event = { ...draft, event_id: sdkEventDerivedIds(draft).event_id };
      return {
        source_id: sourceServiceId,
        applet_id: appletId,
        events: [{ ...event, producer_proof: appletEventProof(keyId, event, signed.service_signing_private_key) }],
      };
    };
    const targetUri = `${colandBaseUrl()}/_arkret/edge/applets/transactions`;
    const submitGhost = (body: ReturnType<typeof ghostTransaction>, idempotencyKey: string) =>
      request.post(targetUri, {
        headers: signedAppletTransactionHeaders({
          body, targetUri, sourceServiceId, destinationServiceId: colandServiceId(),
          keyId, signingKey: signed.service_signing_private_key, idempotencyKey,
        }),
        data: canonicalJson(body),
      });
    const body = ghostTransaction(original);
    const [event] = body.events;
    const response = await submitGhost(body, `ghost-create-${stamp}`);
    expect(response.status(), await response.text()).toBe(200);
    const outcome = await response.json();
    expect(outcome.status, JSON.stringify(outcome.rejections)).toBe("accepted");
    expect(outcome.rejections ?? []).toEqual([]);
    expect(outcome.committed_event_refs).toEqual([expect.objectContaining({
      event_id: event.event_id, stream_ref: streamRef, commit_id: expect.stringMatching(/^ak:stream_commit:/),
    })]);
    const [target] = outcome.committed_event_refs;
    const ghostId = { realm_id: realmId, ghost_id: retypeEventDerivedId(event.event_id, "ghost") };
    const selector = { kind: "realm_ghost_status", realm_ghost_id: ghostId };
    const materialUrl = `${colandBaseUrl()}/_arkret/self/realm-actors/material/resolve`;
    const readMaterial = async (
      fields: { material_kind: "current"; selectors: [typeof selector] } | { material_kind: "event"; target: typeof target },
      status = 200,
    ) => {
      const body = { request_nonce: randomBytes(32).toString("base64url"), realm_ghost_id: ghostId, ...fields };
      const response = await request.post(materialUrl, {
        headers: { ...authHeaders(token, "POST", materialUrl), "content-type": "application/json" },
        data: canonicalJson(body),
      });
      expect(response.status(), await response.text()).toBe(status);
      const value = await response.json();
      if (status === 200) {
        expect(value).toMatchObject({ material_kind: body.material_kind, realm_ghost_id: ghostId, request_nonce: body.request_nonce, requester_actor_id: issuer });
        expect(response.headers()["cache-control"]).toBe("no-store");
      } else {
        expect(value).not.toHaveProperty("material");
      }
      return value;
    };
    await readMaterial({ material_kind: "event", target }, 404);
    const auditGrant = await createGrant("ak.realm.ghost.audit", { kind: "realm_ghost", realm_ghost_id: ghostId });
    const current = await readMaterial({ material_kind: "current", selectors: [selector] });
    expect(current.material.entries).toEqual([{
      status: "present", source_ref: target, current_state: expect.objectContaining({
        selector,
        revision: { commit_id: target.commit_id, stream_position: target.stream_position },
        value: expect.objectContaining({ realm_ghost_id: ghostId, status: "active", external_ref: original.payload.external_ref }),
      }),
    }]);
    const readBack = await readMaterial({ material_kind: "event", target });
    expect(readBack.material.event).toEqual(body.events[0]);
    expect(readBack.material.commit).toMatchObject({ commit_id: target.commit_id, stream_ref: streamRef });
    expect(readBack.material.producer_signer_fact).toBeDefined();
    const revokeGrant = (grant: Awaited<ReturnType<typeof createGrant>>) =>
      submitSignedEventApi(request, token, signedEventEnvelope({
        actorId: admin.id, realmId, kind: "ak.capability.revoke",
        payload: { grant_id: grant.grantId, expected_commit_id: grant.commit.commit_id, reason: "requested_by_admin" },
      }));
    await revokeGrant(auditGrant);
    await readMaterial({ material_kind: "current", selectors: [selector] }, 404);
    await readMaterial({ material_kind: "event", target }, 404);

    await revokeGrant(adminGrant);
    const deniedBody = ghostTransaction({
      ...original,
      created_at: canonicalEventTimestamp(),
      payload: {
        ...original.payload,
        external_ref: { ...ghostExternalNamespace, external_user_id: `revoked-${stamp}` },
      },
    });
    const denied = await submitGhost(deniedBody, `ghost-revoked-${stamp}`);
    expect(denied.status(), await denied.text()).toBe(403);
    const deniedOutcome = await denied.json();
    expect(wireErrCode(deniedOutcome)).toBe("capability_denied");
    expect(deniedOutcome).not.toHaveProperty("committed_event_refs");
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
    const first = await provisionAppletBot(request,token,signed,realmId,`first-${stamp}`,{exerciseAuthoringKats:false});
    const secondIdentity = await buildRealmActorIdentity(request,colandBaseUrl(),`applet-bot-second-${stamp}`);
    const second = await provisionAppletBot(request,token,signed,realmId,`second-${stamp}`,{exerciseAuthoringKats:false,botOperation:secondIdentity});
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

  test("applet installs and provisions a Bot; Service child grants cannot authorize RealmActor impersonation", async ({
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
        capabilities: ["ak.message.create"],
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
          member_actor_id: botActorId(signed,realmId),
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
        { exerciseAuthoringKats: false, delegateBotMessages: true },
      );
      expect(registration.status).toBe("installed");
      expect(registration.bot_actor_id).toEqual(botActorId(signed,realmId));
      expect(registration.portal_realm_id).toBe(realmId);
      // Installation alone authorizes no Bot membership write: an
      // Applet-carried Event must cite an active grant of the Bot itself, and
      // the registration Event is not one (applet-integration.md §8, §11).
      const registrationOnlyJoin = serviceProxyManagedActorEvent({
        signed,
        realmId,
        actorId: registration.bot_actor_id,
        authorizationRef: registration.registration_event_id,
        kind: "ak.member.state",
        payload: {
          realm_id: realmId,
          member_actor_id: registration.bot_actor_id,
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

      const portalStrandId = await resolveDefaultStrandId(request, aliceToken, realmId);
      const events = await queryRealmEventsApi(request, aliceToken, realmId);
      // A valid delivery signature and a terminal Bot Grant cannot replace its producer.
      const directText = `direct Service write after revoke ${stamp}`;
      const directWrite = serviceProxyManagedActorEvent({
        signed,
        realmId,
        actorId: registration.bot_actor_id,
        authorizationRef: botGrantRef,
        kind: "ak.message.create",
        payload: {
          strand_id: portalStrandId,
          track_name: "discussion",
          content: { kind: "ak.content.text", body: directText },
        },
      });
      const directRejected = await rawDeliverAppletEvents(request, signed, [directWrite], `bot-direct-proxy-${stamp}`);
      await expectAppletTransactionProblem(directRejected, "capability_denied");
      expect(await queryRealmEventsApi(request, aliceToken, realmId)).toEqual(events);
      await alicePage.gotoTimelineRealm(realmId);
      await expect(alicePage.page.locator(".message-list")).toBeVisible({timeout:30_000});
      await expect(alicePage.page.locator(".message-list")).not.toContainText(directText);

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
      // The authenticated delivery names a previously accepted install. Its revoke fence blocks new Events.
      const directAfterRevoke = await rawDeliverAppletEvents(
        request,
        signed,
        [directWrite],
        `bot-direct-after-revoke-${stamp}`,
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
      { delegateBotMessages: true },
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
    // A fresh key requires a fresh plan. The original preview asserted an
    // absent registration, which no longer holds after the first commit.
    expect(conflict.status()).toBe(409);
    expect(wireErrCode(await conflict.json())).toBe("applet_install_plan_mismatch");

    // In contrast, the original key is bound to the exact canonical body.
    const altered = structuredClone(firstResult.prepared!);
    const digest = String(altered.commitBody.plan_digest);
    altered.commitBody.plan_digest = digest.slice(0, -1) + (digest.endsWith("0") ? "1" : "0");
    const changed = await rawInstallApplet(request, aliceToken, signed, realmId, `idem-${stamp}`, altered);
    expect(changed.response.status()).toBe(409);
    expect(wireErrCode(await changed.response.json())).toBe("duplicate_conflict");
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
    const registrationEvidence = structuredClone((appletRegistrationPayload(signed).manifest as Record<string,unknown>).registration_epoch_evidence as Record<string,unknown>);
    const missingIntent = structuredClone(prepared.intent);
    delete missingIntent.expected_commit_id;
    const missingEvidence = await request.fetch(previewUrl, {
      method: "POST",
      headers: {
        ...authHeaders(aliceToken, "POST", previewUrl),
        "content-type": "application/json",
      },
      data: canonicalJson({
        applet_package: signed.applet_package,
        install_intent: missingIntent,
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
        install_intent: prepared.intent,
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
        install_intent: prepared.intent,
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
    const validPreview=await request.fetch(previewUrl,{method:"POST",
      headers:{...authHeaders(aliceToken,"POST",previewUrl),"content-type":"application/json"},
      data:canonicalJson({applet_package:signed.applet_package,install_intent:prepared.intent})});
    expect(validPreview.ok()).toBeTruthy();
    const {plan}=await validPreview.json();
    const commitUrl=previewUrl.slice(0,-"/preview".length);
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
      const denied = await request.fetch(commitUrl, {
        method: "POST",
        headers: {
          ...authHeaders(aliceToken, "POST", commitUrl),
          "content-type": "application/json",
          "idempotency-key": "invalid-evidence-"+Date.now(),
        },
        data: canonicalJson({
          applet_package: signed.applet_package,
          authoring_request_basis: candidate.sign(),
          plan_digest:plan.plan_digest,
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

    // Mutate only the detached controller signature.
    const tampered = tamperSignedPackage(signed, (pkg) => {
      const proof = pkg.proof as Record<string, unknown> | undefined;
      if (!proof) {
        throw new Error("signed package is missing controller proof");
      }
      const bytes=Buffer.from(String(proof.signature),"base64url");
      bytes[0]^=1;
      proof.signature=bytes.toString("base64url");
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
// app/bridge → arkret edge (`POST /_arkret/edge/applets/transactions`) MUST
// verify an RFC 9421 HTTP Message Signature per delivery before processing any
// event or side effect.
test.describe("applet inbound transaction push — per-delivery source signature", () => {
  const TRANSACTIONS_PATH = "/_arkret/edge/applets/transactions";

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
      scope_ref: {kind: "realm", realm_id: realmId},
      actor_id: actorId,
      created_at: canonicalEventTimestamp(),
      payload: {
        applet_id: appletId,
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
    const envelope = buildSignalEnvelope({ actorId: alice.id, deviceId: alice.deviceId, realmId: realm, plaintext: { kind: "ak.typing", target_ref: { kind: "strand", strand_id: strand }, typing: true, payload_sequence: Date.now().toString(), ttl_ms: 15_000 } });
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
    const forgedSignature = Buffer.from(forged.signals[0].proof.signature, "base64url");
    expect(forgedSignature).toHaveLength(64);
    forgedSignature[0] = forgedSignature[0]! ^ 1;
    forged.signals[0].proof.signature = forgedSignature.toString("base64url");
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
      { delegateBotMessages: true },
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
    expect(producerProof.jws).toMatch(/^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]{86}$/);
    expect(producerProof).not.toHaveProperty("signature");
    expect(producerProof).not.toHaveProperty("kind");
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
    const [protectedHeader, signature] = String(originalProducer.jws).split("..");
    const replaced = Buffer.from(signature!, "base64url");
    replaced[0] ^= 1;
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
        { ...originalProducer, jws: `${protectedHeader}..${replaced.toString("base64url")}` },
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
      scope_ref: { kind: "realm", realm_id: realmId },
      actor_id: serviceActorId(sourceServiceId),
      applet_id: registration.applet_id,
      authorization_ref: capabilityGrantRefForAction(registration, "ak.applet.bridge_error"),
      created_at: canonicalEventTimestamp(),
      payload: {
        applet_id: registration.applet_id,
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
    throw new Error(`applet transaction has no registered operation: ${args.targetUri}`);
  }
  // Ordinary self Events deduplicate by EventId. The HTTP key is reserved
  // for atomic units, so it must also be absent from the signed components.
  const keyed = new URL(args.targetUri).pathname !== "/_arkret/self/events";
  const signatureParams =
    `("@method" "@target-uri" "@authority" "content-digest" ` +
    `"source-service-id" "destination-service-id"${keyed ? ' "idempotency-key"' : ""});` +
    `created=${created};expires=${expires};nonce="${randomBytes(16).toString("base64url")}";keyid="${keyid}";alg="ed25519"`;
  const signatureBase = [
    `"@method": POST`,
    `"@target-uri": ${args.targetUri}`,
    `"@authority": ${new URL(args.targetUri).host}`,
    `"content-digest": ${contentDigest}`,
    `"source-service-id": ${args.sourceServiceId}`,
    `"destination-service-id": ${args.destinationServiceId}`,
    ...(keyed ? [`"idempotency-key": ${args.idempotencyKey}`] : []),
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
    "source-service-id": args.sourceServiceId,
    "destination-service-id": args.destinationServiceId,
    ...(keyed ? { "idempotency-key": args.idempotencyKey } : {}),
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
      service: [{
        id: `${did}#applet`,
        type: "ArkretService",
        serviceEndpoint: new URL("/", registryBase).href,
        service_kind: "applet_service",
      }],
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
      requested_scopes: [...new Set([...(data.requested_scopes as string[] ?? data.requested_capabilities as string[] ?? data.capabilities as string[] ?? ["ak.message.create"]), "ak.applet.bot.provision"])],
      service_id: projectDidToCoreId(built.did),
      service_id_document: built.didDocument,
      service_genesis_entry: built.entry,
      service_id_method_version_evidence: {
        method: "did:webvh",
        version_id: built.versionId,
        version_created_at: versionTime,
        unversioned_refetch_performed: false,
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
    delegateBotMessages?: boolean;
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
  const bot = await provisionAppletBot(request,token,signed,realmId,idempotencyKey,options);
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

type GhostInstallAuthority = {
  adminGrantId: string;
  namespace: { protocol: string; instance_id: string };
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
    ghostAuthority?: GhostInstallAuthority;
    delegateBotMessages?: boolean;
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
      undefined,
      options.ghostAuthority,
      options.delegateBotMessages,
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
        install_intent: authoring.intent,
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
        authoring_request_basis: authoring.sign(),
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

async function provisionAppletBot(request: APIRequestContext,token:string,signed: SignedPackage,realmId:string,idempotencyKey:string,options:{exerciseAuthoringKats?:boolean; botOperation?: RealmActorIdentity}): Promise<Record<string,unknown>> {
    const configureUrl=`${colandBaseUrl()}/_arkret/self/applets/${encodeURIComponent(signed.applet_package.applet_id)}/configuration`;
    const previewBody={effective_scope:{kind:"realm",realm_id:realmId},service_id:signed.applet_package.service_id,request_id:typedId("request"),display_name:"Applet Bot"};
    const serviceHeaders=(body:Record<string,unknown>,targetUri:string,key:string)=>signedAppletTransactionHeaders({body,targetUri,sourceServiceId:signed.applet_package.service_id,destinationServiceId:colandServiceId(),idempotencyKey:key,keyId:appletProducerKeyRef(signed),signingKey:signed.service_signing_private_key});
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
    const {display_name,...fields}=previewBody;
    const configureBody={command:"configure",intent:{...fields,selection:{kind:"new_bot",display_name}}};
    const configure=()=>request.post(configureUrl,{headers:{...authHeaders(token,"POST",configureUrl),
      "content-type":"application/json","Idempotency-Key":idempotencyKey+"-configure"},data:canonicalJson(configureBody)});
    const configured=await configure();
    expect(configured.status(),await configured.text()).toBe(200);
    const result=await configured.json();
    expect(result.request_id).toBe(previewBody.request_id);
    expect(result.admission_status).toBe("accepted");
    const original=await request.post(authorBaseUrl+"/inspect/configuration-original",{data:{
      request_id:previewBody.request_id,applet_id:signed.applet_package.applet_id}});
    expect(original.status(),await original.text()).toBe(200);
    const execution=await original.json();
    expect(execution.intent).toMatchObject(configureBody.intent);
    const authoringRequest=execution.authoring_request;
    expect(authoringRequest.basis.request_id).toBe(previewBody.request_id);
    if(options.exerciseAuthoringKats!==false){
      const replay=await configure();
      expect(replay.status(),await replay.text()).toBe(200);
      expect(await replay.json()).toEqual(result);
    }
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
          `${authorBaseUrl}/inspect/verify-authoring-original`,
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
      wrongTargetProof.verification_method = `${alternatePrincipalDid}#station-signing`;
      const context="ak.applet_managed_actor_authoring_request_proof.v1";
      const wrongTargetBinding=Buffer.from(context+"\n"+canonicalJson({
        context,payload_digest:canonicalHash(authoringRequestUnsigned(wrongTarget)),
        verification_method:wrongTargetProof.verification_method,created_at:wrongTargetProof.created_at,
        audience_id:wrongTargetProof.audience_id,
      }));
      const signature = sign(null,wrongTargetBinding,alternatePrincipalKey.privateKey);
      wrongTargetProof.signature=signature.toString("base64url");
      expect(verify(null,wrongTargetBinding,createPublicKey(alternatePrincipalKey.privateKey),signature)).toBe(true);
      const wrongTargetResponse = await request.post(
        `${authorBaseUrl}/inspect/verify-authoring-original`,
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
        `${authorBaseUrl}/inspect/verify-authoring-original`,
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
        `${authorBaseUrl}/inspect/verify-authoring-original`,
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
      const proof = untrustedStation.proof as { signature: string };
      const forged = Buffer.from(proof.signature, "base64url");
      expect(forged.length).toBe(64);
      forged[0] ^= 1;
      proof.signature = forged.toString("base64url");
      const untrustedStationResponse = await request.post(
        `${authorBaseUrl}/inspect/verify-authoring-original`,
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
            `${authorBaseUrl}/inspect/verify-authoring-original`,
            authorRequestOptions,
          ),
          request.post(
            `${authorBaseUrl}/inspect/verify-authoring-original`,
            authorRequestOptions,
          ),
        ])
      : [
          await request.post(
            `${authorBaseUrl}/inspect/verify-authoring-original`,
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
        `${authorBaseUrl}/inspect/verify-authoring-original`,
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
  ghostAuthority?: GhostInstallAuthority,
  delegateBotMessages = false,
): Promise<{
  intent: Record<string, unknown>;
  sign: () => Record<string, unknown>;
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
  const grants: Array<{actions: string[]; constraints: CapabilityGrantObject["constraints"]; payload:Record<string,unknown>}> = [];
  const grantActionsById = new Map<string, string[]>();
  for (const action of approvedActions) {
    const botMessage = delegateBotMessages && action === "ak.message.create";
    const ghost = action === "ak.realm.ghost.create" ? ghostAuthority : undefined;
    if (action === "ak.realm.ghost.create" && !ghost) {
      throw new Error("Ghost creation requires an explicit Realm admin grant and an external namespace");
    }
    const unsignedGrant: Pick<CapabilityGrantObject,
      "schema" | "realm_id" | "issuer_actor_id" | "subject" | "actions" |
      "resources" | "constraints" | "issued_at" | "issuer_authority_refs"
    > = {
      schema: "ak.schema.capability.v1",
      realm_id: realmId,
      issuer_actor_id: accountActorId(actorId),
      subject: serviceActorId(signed.applet_package.service_id),
      actions: [action],
      resources: [effectiveScope],
      constraints: [
        {
          constraint_kind: "authority_control",
          effect: "allow",
          max_authority_depth: botMessage ? 1 : 0,
          authority_regrant_allowed: false,
          ...(botMessage ? { allowed_managed_actor_roles: ["bot" as const] } : {}),
        },
        {
          constraint_kind: "authority_control",
          constraint_subkind: "applet_authority",
          effect: "allow",
          applet_id: signed.applet_package.applet_id,
          executed_by: serviceActorId(signed.applet_package.service_id),
          registration_epoch: signed.applet_package.registration_epoch,
          ...(ghost ? { ghost_external_namespace: ghost.namespace } : {}),
        },
        {
          constraint_kind: "temporal",
          constraint_subkind: "window",
          effect: "allow",
          not_before: createdAt,
          expires_at: canonicalTimestamp(
            new Date(Date.parse(createdAt) + 24 * 60 * 60 * 1000),
          ),
        },
      ],
      issued_at: createdAt,
      issuer_authority_refs: ghostAuthority ? [{ kind: "grant", grant_id: ghostAuthority.adminGrantId }] : [
        {
          kind: "realm_root",
          realm_id: realmId,
          authority_event_id: realmAuthorityRootRef(undefined, realmId)!,
          authority_generation: "0",
        },
      ],
    };
    unsignedGrant.constraints?.sort(compareCanonical);
    grants.push({actions: [action],constraints:unsignedGrant.constraints,payload:{grant:unsignedGrant}});
  }
  grants.sort((a,b)=>compareCanonical(a.payload,b.payload));
  const common = {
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
  };
  const intent = {
    ...common,
    schema:"ak.schema.applet_install_intent.v1",
    expected_registration_epoch:signed.applet_package.registration_epoch,
    expected_commit_id:registrationPayload.expected_commit_id,
    issued_at:createdAt,
    authority_ref:ghostAuthority ? ghostAuthority.adminGrantId.replace(/^ak:grant:/,"ak:event:") : realmAuthorityRootRef(undefined,realmId)!,
    capability_grants:grants.map(({actions,constraints})=>({actions,constraints})),
  };
  const sign=()=>{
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

    const capabilityGrantEvents = grants.map(({actions,payload})=>{
      const event=signedEventEnvelope({actorId,realmId,kind:"ak.capability.grant",createdAt,scopeRef:effectiveScope,payload});
      grantActionsById.set(retypeEventDerivedId(String(event.event_id),"grant"),actions);
      return event;
    });
    return {...common,schema:"ak.schema.applet_install_authoring_request_basis.v1",
      registration_event:registrationEvent,capability_grant_events:capabilityGrantEvents};
  };
  return {intent,sign,grantActionsById};
}

function compareCanonical(a:unknown,b:unknown):number{
  return Buffer.compare(Buffer.from(canonicalJson(a)),Buffer.from(canonicalJson(b)));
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
        unversioned_refetch_performed: false,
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
    events_subscribed: pkg.events_subscribed,
    signals_subscribed: pkg.signals_subscribed,
    rate_limited: pkg.rate_limited,
    requested_scopes: pkg.requested_scopes,
    registration_epoch: pkg.registration_epoch,
    webhook_signature_policy: pkg.webhook_signature_policy,
    manifest,
    proof: pkg.proof,
  };
}



function requiredAppletServiceDid(signed: SignedPackage): string {
  const did = signed.service_id_operation?.did;
  if (!did) {
    throw new Error("Applet service proof requires the formal service DID operation");
  }
  return did;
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
  const capabilityGrantRefs = Array.isArray(response.capability_grant_ids)
    ? response.capability_grant_ids.map(String)
    : [];
  expect(new Set(capabilityGrantRefs)).toEqual(
    new Set(grantActionsById.keys()),
  );
  // applet-install-operations.schema.json#/$defs/applet_install_response_body:
  // `registration_event_id` is a bare EventId, not a CommittedEventRef.
  expect(
    response.registration_event_id,
    JSON.stringify(response.registration_event_id),
  ).toEqual(expect.stringMatching(/^ak:event:/));
  return {
    applet_id: String(response.applet_id),
    bot_actor_id: acceptedBotActorId,
    portal_realm_id: realmId,
    namespace:
      signed.applet_package.namespaces?.handles?.[0]?.pattern ??
      signed.applet_package.applet_id,
    status: String(response.effective_status),
    registration_event_id: String(response.registration_event_id),
    capability_grants: capabilityGrantRefs.map((grantRef) => ({
      grant_ref: grantRef,
      actions: grantActionsById.get(grantRef) ?? [],
    })),
  };
}

function typedAppletId(): string {
  return typedId("operation").replace("ak:operation:", "ak:applet:");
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

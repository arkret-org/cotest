import { endpointInput } from "./coland-api/mls";
import { createHash, randomUUID } from "node:crypto";
import {
  expect,
  type APIRequestContext,
  type APIResponse,
} from "@playwright/test";
import { type ColandKey, colandBaseUrl, colandServiceId } from "./env";
import {
  accountActorId,
  eventPrincipalId,
  acceptInviteApi,
  authHeaders,
  canonicalJson,
  canonicalTimestamp,
  currentActorIdApi,
  originalHumanSignerFactApi,
  dispatchSelfInviteApi,
  selfInviteDispatchBody,
  expectJsonOk,
  principalControlRealmForId,
  principalControlRootAuthorizationRefForId,
  registeredEventSigningSeedB64url,
  retypeEventDerivedId,
  refreshEventEnvelopeProof,
  trustDomainFromServiceId,
  type SignedEvent,
  signedEventEnvelope,
  sha256CanonicalJson,
  submitPeerInviteDeliveryApi,
  submitSignedEventApi,
  cotestWire,
  type InviteDeliveryResponseBody,
  type InviteDeliveryRequestBody,
  uuidV7,
  wireErrCode,
} from "./coland-api";
import type { JointUser } from "./users";
import { replaceConsentScopeApi } from "./consent-api";
import type {
  ContactPeer, ContactView, ContactOperationResponseBody,
  ContactRequestBody, ContactPrestateResponseBody,
  KeyPackagesUploadResponseBody,
} from "./generated/spec-wire-objects";

// The extra names below are harness projections, derived from formal wire DTOs.
type ContactState = ContactView["state"];
type ContactScope = ContactView["granted_to_peer_scopes"][number];
type ContactTestProjection = Omit<ContactView, "peer"> & {
  peer: string;
  peerIdentity: ContactPeer;
  granted_by_me: ContactScope[];
  granted_to_me: ContactScope[];
};
type ContactRequestSummary = {
  request_event_id: string;
  acceptance_receipt_digest: string;
  state: ContactState;
};
type ContactResponseSummary = {
  response_event_id: string;
  acceptance_receipt_digest: string;
  state: ContactState;
};
type ContactTombstoneSummary = { tombstone_event_ref: string; state: "tombstoned" };

function contactScopes(scopes: string[]): ContactScope[] {
  const order: ContactScope[] = ["invite", "direct_message", "voice_call", "video_call", "presence"];
  for (const scope of scopes) {
    if (!order.includes(scope as ContactScope)) throw new Error(`invalid Contact scope ${scope}`);
  }
  return [...new Set(scopes)].sort((a, b) => order.indexOf(a as ContactScope) - order.indexOf(b as ContactScope)) as ContactScope[];
}

function contactDigest(label: string, value: unknown) {
  return `sha256:${createHash("sha256").update(label + "\n").update(canonicalJson(value)).digest("hex")}`;
}

async function contactBasis(request: APIRequestContext, token: string, peer: ContactPeer, server?: ColandKey) {
  const url = `${colandBaseUrl(server)}/_arkret/self/contacts/prestate/resolve`;
  const trust_domain = trustDomainFromServiceId(colandServiceId(server));
  const actor = accountActorId(await currentActorIdApi(request, token, {server}), server);
  const state = await expectJsonOk<ContactPrestateResponseBody>(await request.post(url, {
    headers: { ...authHeaders(token, "POST", url), "content-type": "application/json" }, data: canonicalJson({ trust_domain, peer }),
  }), "resolve exact Contact prestate");
  expect(state.peer).toEqual(peer);
  expect(state.trust_domain).toBe(trust_domain);
  const head = state.own_direction_head;
  if ((state.state === "never_written") !== !head) throw new Error("ambiguous Contact direction head");
  const first = head?.first_round_id ?? state.active_relationship?.first_round_id ?? state.closed_fact?.first_round_id;
  const payload = {
    peer, trust_domain_id: trust_domain, revision: (head?.revision ?? 0) + 1,
    ...(head ? { predecessor_event_id: head.head_event_id } : {}),
    ...(first ? { initial_contact_round_id: first } : {}),
  };
  return { state, payload, actorId: actor, realmId: principalControlRealmForId(actor.account_id.principal_id) };
}

// invite-addressing.md §5.1: `disclosed_outcome` is a closed two-value enum
// (`delivered | blocked`). Quarantine MUST NOT be disclosed at all — it is
// reported as `status="deferred"` with no `disclosed_outcome`.
type InviteConsentGrant = { eventRef: string };

export async function grantInviteConsentArkret(
  request: APIRequestContext,
  token: string,
  holder: JointUser,
  peerId: string,
  opts: { server?: ColandKey; peerStationId?: string } = {},
): Promise<InviteConsentGrant> {
  const peer = {
    kind: "actor" as const,
    actor_id: accountActorId(peerId, opts.server, opts.peerStationId),
  };
  const { event } = await replaceConsentScopeApi(request, token, holder.id, peer, "invite", {
    consent_scope: "invite",
    expires_at: canonicalTimestamp(new Date(Date.now() + 24 * 60 * 60 * 1000)),
  }, opts);
  return { eventRef: String(event.event_id) };
}

// ── Contact request / respond / list / tombstone. ──

// contact-and-direct-conversation.md §2: a temporary admission failure is
// not a durable outcome. Replay the same commit, including its signed Event
// and idempotency key; only the HTTP authentication proof is refreshed.
const contactCommitRetries = new Map<string, number[]>();

async function submitContactCommit(
  request: APIRequestContext,
  token: string,
  url: string,
  body: Record<string, unknown>,
  key = uuidV7(),
): Promise<APIResponse> {
  const submission = canonicalJson(body);
  const event = body.signed_event as Record<string, unknown>;
  const retryScope = canonicalJson({ actor_id: event.actor_id, endpoint: url });
  const deadline = Date.now() + 30_000;
  for (;;) {
    const response = await request.post(url, {
      headers: {
        ...authHeaders(token, "POST", url),
        "Idempotency-Key": key,
        "content-type": "application/json",
      },
      data: submission,
      timeout: Math.max(1, deadline - Date.now()),
    });
    if (response.status() !== 503) return response;
    const problem: unknown = await response.json().catch(() => undefined);
    if (wireErrCode(problem) !== "temporarily_unavailable") return response;
    const now = Date.now();
    const retries = (contactCommitRetries.get(retryScope) ?? [])
      .filter((sentAt) => sentAt > now - 300_000);
    contactCommitRetries.set(retryScope, retries);
    if (retries.length >= 5) return response;
    const retryAfter = response.headers()["retry-after"];
    const bodyHint = (problem as Record<string, unknown>).retry_after_ms;
    const hint = retryAfter
      ? /^\d+$/.test(retryAfter)
        ? Number(retryAfter) * 1_000
        : Math.max(0, Date.parse(retryAfter) - Date.now())
      : typeof bodyHint === "number" && bodyHint > 0 ? bodyHint : 0;
    const backoff = Math.min(60_000, 1_000 * 2 ** retries.length);
    const retryDelay = Math.max(
      Number.isFinite(hint) ? hint : 0,
      backoff * (1 + Math.random() * 0.2),
    );
    if (Date.now() + retryDelay >= deadline) return response;
    // Reserve the shared attempt before yielding, including concurrent calls.
    retries.push(now + retryDelay);
    await response.dispose();
    await new Promise((resolve) => setTimeout(resolve, retryDelay));
  }
}

export async function requestContactArkret(
  request: APIRequestContext,
  token: string,
  target: string,
  opts: {
    requestedScopes: string[];
    message?: string;
    idempotencyKey?: string;
    server?: ColandKey;
    recipientServiceId?: string;
    /**
     * Introduction evidence is required for a cross-Station
     * request.  The recipient's default policy quarantines
     * `explicit_address`, so callers exercising a real federation delivery
     * should pass a locator (or another allow-listed evidence kind).
     */
    introductionEvidence?: ContactRequestBody["introduction_evidence"];
  },
): Promise<{ outcome: ContactRequestSummary; response: APIResponse }> {
  const url = `${colandBaseUrl(opts.server)}/_arkret/self/contacts/request`;
  const peer = { kind: "human" as const, account_id: accountActorId(target, opts.server, opts.recipientServiceId).account_id };
  const {actorId, realmId, payload} = await contactBasis(request,token,peer,opts.server);
  const introduction_evidence = opts.introductionEvidence ?? {kind:"same_station"};
  const signed_event = signedEventEnvelope({actorId, realmId, kind:"ak.contact.requested", payload:{
    ...payload, granted_to_peer_scopes:contactScopes(opts.requestedScopes),
    introduction_evidence_digest: contactDigest("ak.contact.introduction-evidence.v1",introduction_evidence),
    ...(opts.message !== undefined ? {message:opts.message} : {}),
  }});
  const response = await submitContactCommit(request,token,url,{signed_event,introduction_evidence},opts.idempotencyKey);
  const accepted = await expectJsonOk<ContactOperationResponseBody>(response, "contact request");
  if(accepted.status!=="accepted" || accepted.operation_kind!=="request") throw new Error("Contact request not accepted");
  expect(accepted.acceptance_receipt_digest).toMatch(/^sha256:[0-9a-f]{64}$/);
  const outcome:ContactRequestSummary = {request_event_id:signed_event.event_id,acceptance_receipt_digest:accepted.acceptance_receipt_digest,state:"pending_outgoing"};
  return { outcome, response };
}

/**
 * Resolve a short-lived Principal Locator from a server's public locator
 * endpoint.  The resulting object is suitable for
 * `requestContactArkret(..., { introductionEvidence: { kind: "locator_ref",
 * principal_locator: locator } })` and satisfies the recipient policy's
 * allow-listed `locator_ref` evidence requirement.
 */
export async function resolvePrincipalLocator(
  request: APIRequestContext,
  subjectId: string,
  server: ColandKey,
  sessionToken: string,
): Promise<Extract<ContactRequestBody["introduction_evidence"], { kind: "locator_ref" }>["principal_locator"]> {
  const issueUrl = `${colandBaseUrl(server)}/_arkret/self/invite-locators`;
  const issue = await request.post(issueUrl, {
    headers: {
      ...authHeaders(sessionToken, "POST", issueUrl),
      "Idempotency-Key": randomUUID(),
      "content-type": "application/json",
    },
    data: canonicalJson({ ttl_ms: 900_000 }),
  });
  const issued = await expectJsonOk<{
    locator_token: string;
  }>(issue, `issue principal locator for ${subjectId}`);
  const response = await request.post(
    `${colandBaseUrl(server)}/_arkret/open/invite-locators/resolve`,
    {
      headers: { "content-type": "application/json" },
      data: canonicalJson({ locator_token: issued.locator_token }),
    },
  );
  const locator = await expectJsonOk<Extract<ContactRequestBody["introduction_evidence"], { kind: "locator_ref" }>["principal_locator"]>(
    response,
    `resolve principal locator for ${subjectId}`,
  );
  expect(locator.account_id).toEqual(accountActorId(subjectId, server).account_id);
  return locator;
}

export async function respondContactArkret(
  request: APIRequestContext,
  token: string,
  opts: {
    requestId: string;
    requesterId: string;
    action: "accept" | "reject";
    grantedScopes?: string[];
    server?: ColandKey;
    requesterServiceId?: string;
  },
): Promise<ContactResponseSummary> {
  let row: ContactTestProjection | undefined;
  await expect
    .poll(
      async () => {
        const rows = await listContactsArkret(request, token, {
          server: opts.server,
        });
        const matches = rows.filter(
          (candidate) =>
            candidate.peer === opts.requesterId &&
            candidate.request_event_id === opts.requestId &&
            (!opts.requesterServiceId ||
              (candidate.peerIdentity.kind === "human" &&
                candidate.peerIdentity.account_id.station_id ===
                  opts.requesterServiceId)),
        );
        if (matches.length > 1) {
          throw new Error("Contact response requires an exact AccountId");
        }
        row = matches[0];
        return row?.state === "pending_incoming";
      },
      {
        message: `contact ${opts.requesterId} exposes the exact pending incoming request`,
        timeout: 30_000,
        intervals: [250, 500, 1_000, 2_000],
      },
    )
    .toBe(true);
  if (!row || row.state !== "pending_incoming" || !row.request_event_id) {
    throw new Error(`contact ${opts.requesterId} exposes no pending incoming request`);
  }
  const accepting = opts.action==="accept";
  const url = `${colandBaseUrl(opts.server)}/_arkret/self/contacts/${accepting ? "respond" : "reject"}`;
  const {actorId,realmId,payload,state}=await contactBasis(request,token,row.peerIdentity,opts.server);
  const incoming=state.inbound_pending_request;
  if (!incoming || incoming.request_event_id !== row.request_event_id) throw new Error("pending Contact request changed");
  const binding={request_event_id:incoming.request_event_id,request_acceptance_receipt_digest:incoming.acceptance_receipt_digest};
  const peer = row.peerIdentity.kind==="human" ? {kind:"account",account_id:row.peerIdentity.account_id} : row.peerIdentity.actor_id;
  const sorted_pair_member_ids=[actorId,peer].sort((a,b)=>Buffer.compare(Buffer.from(canonicalJson(a)),Buffer.from(canonicalJson(b))));
  const signed_event=signedEventEnvelope({actorId,realmId,kind:accepting?"ak.contact.accepted":"ak.contact.rejected",
    payload:{...payload,...binding,...(accepting?{
      contact_round_id:contactDigest("ak.contact.round.v1",{kind:"normal",sorted_pair_member_ids,...binding}),
      granted_to_peer_scopes:contactScopes(opts.grantedScopes ?? [])
    }:{})}});
  const response=await submitContactCommit(request,token,url,{signed_event});
  const accepted=await expectJsonOk<ContactOperationResponseBody>(response,"contact response");
  if(accepted.status!=="accepted" || (accepted.operation_kind!=="response" && accepted.operation_kind!=="reject") ||
     (accepted.operation_kind==="response")!==accepting) throw new Error("wrong Contact response branch");
  if(accepted.operation_kind==="response"){
    expect(accepted.head_event_id).toBe(signed_event.event_id);
    expect(accepted.revision).toBe(payload.revision);
  }
  expect(accepted.acceptance_receipt_digest).toMatch(/^sha256:[0-9a-f]{64}$/);
  return {response_event_id:signed_event.event_id,acceptance_receipt_digest:accepted.acceptance_receipt_digest,state:accepting?"accepted":"rejected"};
}

async function listContactsArkret(
  request: APIRequestContext,
  token: string,
  opts: { server?: ColandKey } = {},
): Promise<ContactTestProjection[]> {
  const url = `${colandBaseUrl(opts.server)}/_arkret/self/contacts`;
  const response = await request.get(url, {
    headers: authHeaders(token, "GET", url),
  });
  const body = await expectJsonOk<{ contacts: ContactView[] }>(
    response,
    "list contacts",
  );
  return body.contacts.map((row) => {
    const peer = row.peer;
    const peerId =
      peer?.kind === "human" && typeof peer.account_id?.principal_id === "string"
        ? peer.account_id.principal_id
        : peer?.kind === "agent" && peer.actor_id
          ? eventPrincipalId({ actor_id: peer.actor_id })
          : undefined;
    if (!peerId) {
      throw new Error(`contact row has an invalid canonical peer: ${JSON.stringify(row.peer)}`);
    }
    return {
      ...row,
      peer: peerId,
      peerIdentity: peer,
      granted_by_me: row.granted_to_peer_scopes,
      granted_to_me: row.granted_by_peer_scopes,
    };
  });
}

export async function contactRow(
  request: APIRequestContext,
  token: string,
  peer: string,
  opts: { server?: ColandKey } = {},
): Promise<ContactTestProjection | undefined> {
  const rows = await listContactsArkret(request, token, opts);
  const matches = rows.filter((row) => row.peer === peer);
  if (matches.length > 1) throw new Error("contact principal maps to multiple Station accounts; select a complete peer identity");
  return matches[0];
}

export async function tombstoneContactArkret(
  request: APIRequestContext,
  token: string,
  contact: string,
  opts: {
    // Cross-PS addressing (spec contact-and-direct-conversation.md §4.1): the
    // peer's home service DID so coland federates the `ak.contact.tombstone`
    // fact to the peer's Station via `ak.peer.contact.command.submit.v1`.
    peerServiceId?: string;
    server?: ColandKey;
  } = {},
): Promise<ContactTombstoneSummary> {
  const row = await contactRow(request, token, contact, {
    server: opts.server,
  });
  if (!row) {
    throw new Error(`contact ${contact} is unavailable for tombstone`);
  }
  const {actorId,realmId,payload,state}=await contactBasis(request,token,row.peerIdentity,opts.server);
  if(state.state!=="active" || !state.active_relationship || !payload.predecessor_event_id || !payload.initial_contact_round_id) throw new Error("missing active Contact lineage");
  const signed_event=signedEventEnvelope({actorId,realmId,kind:"ak.contact.tombstone",payload:{
    ...payload,contact_round_id:state.active_relationship.current_round_id,
  }});
  const response=await submitContactCommit(request,token,`${colandBaseUrl(opts.server)}/_arkret/self/contacts/tombstone`,{signed_event});
  const accepted=await expectJsonOk<ContactOperationResponseBody>(response,"tombstone Contact");
  if(accepted.status!=="accepted" || accepted.operation_kind!=="tombstone")throw new Error("Contact tombstone not accepted");
  expect(accepted.head_event_id).toBe(signed_event.event_id);
  expect(accepted.revision).toBe(payload.revision);
  return {tombstone_event_ref:accepted.head_event_id,state:"tombstoned"};
}

async function uploadDirectConversationKeyPackage(
  request: APIRequestContext,
  token: string,
  user: JointUser,
  opts: { server?: ColandKey } = {},
): Promise<void> {
  const { upload_request } = cotestWire<{ upload_request: Record<string, unknown> }>("mls-keypackages", {
    endpoint: await endpointInput(request, { id:user.id, deviceId:user.deviceId, token, server:opts.server }),
    count: 1,
  });
  const url = `${colandBaseUrl(opts.server)}/_arkret/self/keys/keypackages/upload`;
  const response = await request.post(url, {
    headers: {
      ...authHeaders(token, "POST", url),
      "content-type": "application/json",
    },
    data: canonicalJson(upload_request),
  });
  const body = await expectJsonOk<KeyPackagesUploadResponseBody>(response, `upload direct-conversation KeyPackage ${user.id}`);
  expect(body.accepted_count).toBe(1);
  expect(body.rejections ?? []).toEqual([]);
}


// ── Realm-pull (consent_grant evidence) invite delivery. ──

export type IntroductionEvidence = Extract<
  InviteDeliveryRequestBody["introduction_evidence"],
  { kind: "consent_grant" | "explicit_address" }
>;

// Build a `ak.invite.create` invite event whose payload satisfies coland's
// invite-delivery consistency checks (src/routing/invites.rs
// validate_invite_delivery_consistency + projection required fields):
//   - kind == ak.invite.create
//   - payload.invitee_id == invite_address.account_id.principal_id
//   - payload.invite_delivery_target.account_id.station_id == recipient svc
//   - payload.introduction_evidence_digest == sha256(canonical_json(evidence))
//   - the invite id is retyped from the create Event id and omitted from payload
function buildInviteCreateEvent(args: {
  inviterId: string;
  realmId: string;
  inviteeId: string;
  recipientServiceId: string;
  recipientServer?: ColandKey;
  evidence: IntroductionEvidence;
  inviteId?: string;
  expiresAt?: string;
}): { event: SignedEvent; inviteId: string } {
  const expiresAt =
    args.expiresAt ??
    canonicalTimestamp(new Date(Date.now() + 7 * 24 * 60 * 60 * 1000));
  const evidenceDigest = `sha256:${createHash("sha256")
    .update(canonicalJson(args.evidence))
    .digest("hex")}`;
  const event = signedEventEnvelope({
    actorId: args.inviterId,
    realmId: args.realmId,
    kind: "ak.invite.create",
    payload: {
      invitee_account_id: {
          principal_id: args.inviteeId,
          station_id: args.recipientServiceId,
      },
      introduction_evidence_digest: evidenceDigest,
      expires_at: expiresAt,
    },
  });
  const inviteId = retypeEventDerivedId(String(event.event_id), "invite");
  if (args.inviteId !== undefined && args.inviteId !== inviteId) {
    throw new Error(
      "invite id override must equal the create Event-derived id",
    );
  }
  return { event, inviteId };
}

// Persist the durable `ak.invite.create` fact on the inviter's Station
// and then start private delivery for it.
//
// invite-addressing.md §7 splits the two hops by actor: an authenticated CLIENT
// only ever calls `ak.self.invites.command.dispatch.v1` on its own Principal
// Server, and only a Station may speak `ak.peer.invites.command.submit.v1`
// (§7 step 1 binds that surface to verified service-to-service authentication).
// Same-service delivery therefore goes through dispatch, whose local branch
// reruns the very same §7 verification from step 4 and yields the same graded
// disclosure. The cross-server variant still posts to the peer surface: those
// scenarios deliberately exercise the RECEIVING server, standing in for an
// inviter Station whose durable outbox is out of this helper's scope.
async function deliverInvite(
  request: APIRequestContext,
  args: {
    inviterId: string;
    inviterToken: string;
    realmId: string;
    inviteeId: string;
    evidence: IntroductionEvidence;
    originServer: ColandKey;
    recipientServer: ColandKey;
    idempotencyKey?: string;
    idempotencyKeyPrefix: string;
    context: string;
  },
): Promise<{
  outcome: InviteDeliveryResponseBody;
  inviteId: string;
}> {
  const recipientServiceId = colandServiceId(args.recipientServer);
  const { event } = buildInviteCreateEvent({
    inviterId: args.inviterId,
    realmId: args.realmId,
    inviteeId: args.inviteeId,
    recipientServiceId,
    recipientServer: args.recipientServer,
    evidence: args.evidence,
  });
  refreshEventEnvelopeProof(event);
  // The Station answers submission with the StreamCommit that covers the Event.
  // That commit is what the recipient Station verifies the delivery against,
  // so it travels with the request as committed evidence.
  const submitOutcome = await submitSignedEventApi(request, args.inviterToken, event, {
    server: args.originServer,
    context: args.context,
  });
  const inviteCommit = (submitOutcome as Record<string, unknown>).commit as
    InviteDeliveryRequestBody["invite_commit"];
  const acceptedEventId = String(event.event_id);
  const inviteId = retypeEventDerivedId(acceptedEventId, "invite");
  const inviteAddress = {
    account_id: {
      principal_id: args.inviteeId,
      station_id: recipientServiceId,
    },
  };
  const idempotencyKey =
    args.idempotencyKey ?? `${args.idempotencyKeyPrefix}:${inviteId}`;

  if (args.originServer === args.recipientServer) {
    const body = selfInviteDispatchBody({
      eventId: acceptedEventId,
      inviteAddress,
      evidence: args.evidence,
    });
    return {
      outcome: await dispatchSelfInviteApi(request, args.inviterToken, body, {
        idempotencyKey,
        server: args.originServer,
      }),
      inviteId,
    };
  }

  const body: InviteDeliveryRequestBody = {
    schema: "ak.schema.invite_delivery_request.v1",
    // `signedEventEnvelope` still returns an untyped record — wiring the Event
    // envelope itself to the generated type is the remaining B3 item.
    invite_event: event as InviteDeliveryRequestBody["invite_event"],
    // §7 step 4: the receiver cannot resolve the invite Realm's authority
    // itself, so the covering StreamCommit and the locator hints that reach the
    // inviter's Station travel with the request.
    invite_commit: inviteCommit,
    producer_signer_fact: await originalHumanSignerFactApi(
      request, args.inviterToken,
      event as InviteDeliveryRequestBody["invite_event"], inviteCommit,
      { server: args.originServer },
    ),
    authority_locator_hints: [
      {
        service_kind: "station",
        service_id: colandServiceId(args.originServer),
        source: "invite",
      },
    ],
    invite_address: inviteAddress,
    introduction_evidence: args.evidence,
  };
  return {
    outcome: await submitPeerInviteDeliveryApi(request, body, {
      origin: colandServiceId(args.originServer),
      destination: recipientServiceId,
      server: args.recipientServer,
    }),
    inviteId,
  };
}

// High-trust `consent_grant` pull: the invitee already issued the inviter an
// current explicit `invite` permission (§2), so §5.1 lets the outcome be disclosed.
export async function deliverInviteWithConsentGrant(
  request: APIRequestContext,
  args: {
    inviterId: string;
    inviterToken: string;
    realmId: string;
    inviteeId: string;
    consentGrantRef: Extract<IntroductionEvidence, { kind: "consent_grant" }>["consent_grant_event_id"];
    originServer: ColandKey;
    recipientServer: ColandKey;
    idempotencyKey?: string;
  },
): Promise<{
  outcome: InviteDeliveryResponseBody;
  inviteId: string;
}> {
  return await deliverInvite(request, {
    ...args,
    evidence: {
      kind: "consent_grant",
      consent_grant_event_id: args.consentGrantRef,
    },
    idempotencyKeyPrefix: "cotest-contact-graph",
    context: "persist shared consent-grant invite",
  });
}

// Submit `ak.invite.accept` as the invitee to join the realm.
export async function acceptInviteArkret(
  request: APIRequestContext,
  token: string,
  args: {
    accepterId: string;
    realmId: string;
    inviteId: string;
    server?: ColandKey;
    sealBasis?: Record<string, unknown>;
  },
) {
  return await acceptInviteApi(
    request,
    token,
    args.accepterId,
    args.realmId,
    args.inviteId,
    {
      server: args.server,
    },
  );
}

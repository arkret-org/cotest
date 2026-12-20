import { createHash, createPrivateKey, randomBytes, sign, type KeyObject } from "node:crypto";
import { expect, operationSelector, type APIRequestContext, type APIResponse } from "../../helpers/arkret-test";
import { colandBaseUrl, colandServiceId } from "../../helpers/env";
import { canonicalEventTimestamp, canonicalJson, sdkEventDerivedIds, queryRealmEventsApi, serviceActorId, wireErrCode } from "../../helpers/coland-api";
import { type SignedPackage, type ManagedActorId, appletEventProof } from "./applet-bridge-material";


/// Deliberately invalid Service proxy: a child naming the RealmActor cannot
/// authorize its Service producer. Used only to verify zero-write rejection.
export function serviceProxyManagedActorEvent(args: {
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

export function appletProducerKeyRef(signed: SignedPackage): string {
  return String(
    (signed.applet_package.webhook_signature_policy as Record<string, unknown>).key_ref,
  );
}

/// Deliver Applet-carried Events through the inbound transaction rail with the
/// Service's per-delivery RFC 9421 signature (applet-integration.md §7.3.1).
export async function rawDeliverAppletEvents(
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

export async function deliverAppletEvents(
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

export async function submitManagedActorCreation(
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
export async function rejectServiceProxyMembership(args: {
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

export async function expectAppletTransactionProblem(
  response: APIResponse,
  code: "failed_precondition" | "duplicate_conflict" | "capability_denied",
) {
  expect(response.status()).toBe(code === "capability_denied" ? 403 : 409);
  const problem = await response.json();
  expect(wireErrCode(problem)).toBe(code);
  expect(problem).not.toHaveProperty("committed_event_refs");
}

export function signedAppletTransactionHeaders(args: {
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

export function developmentAppletPrivateKey(verificationMethod: string) {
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

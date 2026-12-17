// Exact-peer complete Consent editing. List summaries are display-only.
import { randomBytes } from "node:crypto";
import { expect, type APIRequestContext } from "@playwright/test";
import { colandBaseUrl, colandServiceId, type ColandKey } from "./env";
import {
  accountActorId, authHeaders, canonicalJson, cotestWire, currentActorIdApi, expectJsonOk,
  principalControlRealmForId, principalControlRootAuthorizationRefForId,
  sha256CanonicalJson, signedEventEnvelope,
} from "./coland-api";
import type {
  ConsentCurrentReadResponseBody, ConsentCurrentReadRequestBody, ConsentPeer,
  ConsentPermission, ConsentReplacePayload, ConsentView,
} from "./generated/spec-wire-objects";

type HumanSelfConsent = Omit<ConsentCurrentReadResponseBody, "proof">;

export type { ConsentPeer, ConsentPermission, ConsentReplacePayload, ConsentView };
export type ConsentSubmitOutcome = {
  status: "committed" | "duplicate";
  commit: ConsentView["revision"] & { event_id: string; committed_at: string };
};

export function consentPermissions(current: HumanSelfConsent): ConsentPermission[] {
  return current.current.state === "present"
    ? structuredClone(current.current.current_state.value.permissions) : [];
}

export function consentExpectedCommitId(current: HumanSelfConsent): ConsentReplacePayload["expected_commit_id"] {
  return current.current.state === "present"
    ? current.current.current_state.revision.commit_id
    : null;
}

export async function readConsentCurrentApi(
  request: APIRequestContext, token: string, holderId: string, peer: ConsentPeer,
  opts: { server?: ColandKey } = {},
): Promise<HumanSelfConsent> {
  // Only registered Human fixtures use this helper. Pin the holder and
  // original PCR before the read, independently of the returned generation.
  const expectedRealm = principalControlRealmForId(holderId);
  expect(await currentActorIdApi(request, token, opts)).toBe(holderId);
  const input: ConsentCurrentReadRequestBody = {
    holder_account_id: accountActorId(holderId, opts.server).account_id,
    peer,
    audience_actor_id: { kind: "service", service_id: colandServiceId(opts.server) },
    nonce: randomBytes(32).toString("base64url"),
  };
  const url = `${colandBaseUrl(opts.server)}/_arkret/self/consents/current`;
  const response = await request.post(url, {
    headers: { ...authHeaders(token, "POST", url), "content-type": "application/json" },
    data: canonicalJson(input),
    maxRedirects: 0,
  });
  expect(response.url()).toBe(url);
  const current = await expectJsonOk<HumanSelfConsent>(response, "complete exact-peer Consent current");
  expect(current.request_digest).toBe(`sha256:${sha256CanonicalJson(input)}`);
  expect(current.realm_id).toBe(principalControlRealmForId(holderId));
  expect(current.effective_stream_head.stream_ref).toEqual({ kind: "realm", realm_id: current.realm_id });
  expect(Date.parse(current.evaluated_at)).toBeLessThanOrEqual(Date.now());
  expect(Date.parse(current.expires_at)).toBeGreaterThan(Date.now());
  expect(Date.parse(current.expires_at) - Date.parse(current.evaluated_at)).toBeLessThanOrEqual(30_000);
  if (current.current.state === "present") {
    expect(current.current.current_state.selector).toEqual({ kind: "consent", peer_actor_id: peer.actor_id });
    expect(current.current.current_state).not.toHaveProperty("source_stream_ref");
    expect(current.current.current_state.revision.stream_position).toBeLessThanOrEqual(current.effective_stream_head.stream_position);
  }
  expect(current).not.toHaveProperty("proof");
  expect(cotestWire<{ verified: boolean }>("verify-human-self-consent-current", {
    request: input, outcome: current, expected_realm_id: expectedRealm,
  }).verified, "SDK must validate the Human self Consent cut").toBe(true);
  return current;
}

export function consentReplacementEvent(holderId: string, payload: ConsentReplacePayload, server?: ColandKey) {
  return signedEventEnvelope({
    actorId: holderId, server, realmId: principalControlRealmForId(holderId),
    authorizationRef: principalControlRootAuthorizationRefForId(holderId),
    kind: "ak.consent.replace", payload,
  });
}

export async function replaceConsentApi(
  request: APIRequestContext, token: string, holderId: string,
  payload: ConsentReplacePayload, opts: { server?: ColandKey } = {},
) {
  const event = consentReplacementEvent(holderId, payload, opts.server);
  // Keep the complete signed request as the caller's exact retry unit.
  const submission = canonicalJson({ event });
  const url = `${colandBaseUrl(opts.server)}/_arkret/self/events`;
  const submit = () => request.post(url, {
    headers: { ...authHeaders(token, "POST", url), "content-type": "application/json" },
    data: submission,
  });
  const { commit } = await expectJsonOk<ConsentSubmitOutcome>(await submit(), "complete Consent replacement");
  expect(commit.event_id).toBe(event.event_id);
  const current = await readConsentCurrentApi(request, token, holderId, payload.peer, opts);
  if (current.current.state !== "present") throw new Error("accepted Consent row is missing");
  const view: ConsentView = {
    peer: payload.peer,
    permission_scopes: consentPermissions(current).map(p => p.consent_scope),
    revision: current.current.current_state.revision,
    updated_at: commit.committed_at,
  };
  expect(view.revision.commit_id).toBe(commit.commit_id);
  expect(view.permission_scopes).toEqual(payload.permissions.map(p => p.consent_scope));
  return { view, commit, event, submission, submit };
}

export async function replaceConsentScopeApi(
  request: APIRequestContext, token: string, holderId: string, peer: ConsentPeer,
  scope: ConsentPermission["consent_scope"], permission: ConsentPermission | undefined,
  opts: { server?: ColandKey } = {},
) {
  const current = await readConsentCurrentApi(request, token, holderId, peer, opts);
  const permissions = consentPermissions(current).filter((p) => p.consent_scope !== scope);
  if (permission) {
    expect(permission.consent_scope).toBe(scope);
    permissions.push(structuredClone(permission));
  }
  const order = ["invite", "voice_call", "video_call", "presence"];
  permissions.sort((a, b) => order.indexOf(a.consent_scope) - order.indexOf(b.consent_scope));
  return replaceConsentApi(request, token, holderId, {
    peer, expected_commit_id: consentExpectedCommitId(current), permissions,
  }, opts);
}

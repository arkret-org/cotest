// Harness self-test for the four cotest mock services (idp / email /
// witness / audit-agent). These run against the running mocks started by
// run-joint-e2e.ps1 and assert each mock's contract still holds, so that
// scenarios that rely on a particular endpoint do not silently drift when
// the mock implementation changes.
//
// All tests in this file are tagged @fully-implemented so they run under
// the default `joint-smoke` profile. If the corresponding mock is not
// started for a given run, the test is skipped (rather than fail).

import { createHash, createPublicKey, verify } from "node:crypto";
import { expect, test } from "../../helpers/arkret-test";
import {
  mockAppletRegistryBaseUrl,
  mockEmailBaseUrl,
  mockIdpBaseUrl,
  mockPushGatewayBaseUrl,
  mockWitnessBaseUrl,
  mockWitnessQuorumBaseUrls,
  mockWitnessQuorumDids,
} from "../../helpers/env";
import { createDidHostClient } from "../../helpers/did-host";
import { createMimiFacadeClient } from "../../helpers/mimi-facade";
import { canonicalJson, projectDidToCoreId, sha256CanonicalJson } from "../../helpers/coland-api";

function b64url(buf: Buffer): string {
  return buf.toString("base64url");
}

test.describe("harness mocks selftest @fully-implemented", () => {
  test("mock-idp: scenario, PKCE happy path, force_error matrix", async ({ request }) => {
    const baseUrl = mockIdpBaseUrl();
    test.skip(!baseUrl, "mock-idp not started for this run");

    const loginHint = `selftest-${Date.now()}`;
    const sub = "alice-selftest";
    const email = "alice@selftest.invalid";

    const scenarioResp = await request.post(`${baseUrl}/scenarios`, {
      data: { login_hint: loginHint, sub, email },
    });
    expect(scenarioResp.status()).toBe(200);

    // PKCE happy path
    const verifier = "verifier-selftest-abc-123";
    const challenge = b64url(createHash("sha256").update(verifier).digest());
    const authUrl = new URL(`${baseUrl}/authorize`);
    authUrl.searchParams.set("login_hint", loginHint);
    authUrl.searchParams.set("redirect_uri", "http://rp/cb");
    authUrl.searchParams.set("state", "xyz");
    authUrl.searchParams.set("client_id", "rp-selftest");
    authUrl.searchParams.set("code_challenge", challenge);
    authUrl.searchParams.set("code_challenge_method", "S256");
    const authResp = await request.get(authUrl.toString(), { maxRedirects: 0 });
    expect(authResp.status()).toBe(302);
    const location = authResp.headers()["location"];
    expect(location).toBeTruthy();
    const code = new URL(location).searchParams.get("code")!;
    expect(code).toBeTruthy();

    const tokenResp = await request.post(`${baseUrl}/token`, {
      form: { code, code_verifier: verifier, client_id: "rp-selftest" },
    });
    expect(tokenResp.status()).toBe(200);
    const tokenBody = await tokenResp.json();
    expect(tokenBody.token_type).toBe("Bearer");
    expect(typeof tokenBody.id_token).toBe("string");
    const idPayload = JSON.parse(
      Buffer.from(tokenBody.id_token.split(".")[1], "base64url").toString(),
    );
    expect(idPayload.sub).toBe(sub);
    expect(idPayload.email).toBe(email);

    // Force error path
    const badHint = `${loginHint}-bad`;
    await request.post(`${baseUrl}/scenarios`, {
      data: { login_hint: badHint, force_error: "unauthorized_client" },
    });
    const badAuth = await request.get(
      `${baseUrl}/authorize?login_hint=${badHint}&redirect_uri=http://rp/cb&state=q&client_id=rp`,
      { maxRedirects: 0 },
    );
    const badCode = new URL(badAuth.headers()["location"]).searchParams.get("code")!;
    const badToken = await request.post(`${baseUrl}/token`, {
      form: { code: badCode },
    });
    expect(badToken.status()).toBe(400);
    expect((await badToken.json()).error).toBe("unauthorized_client");

    // Inspect log contains both scenario rows
    const inspect = await (await request.get(`${baseUrl}/inspect`)).json();
    expect(inspect.kinds.scenarios.length).toBeGreaterThanOrEqual(2);
  });

  test("mock-email: delivery inbox retains expiry metadata and retired claim is absent", async ({ request }) => {
    const baseUrl = mockEmailBaseUrl();
    test.skip(!baseUrl, "mock-email not started for this run");

    const to = `alice-${Date.now()}@selftest.invalid`;
    // Delivery records retain expiry; the retired verification service is absent.
    const expiringToken = `expiring-${Date.now()}`;
    const sendExpiring = await request.post(`${baseUrl}/mock/email/verification/send`, {
      data: { to, token: expiringToken, ttl_seconds: 1, body_html: "<p>hi</p>" },
    });
    expect(sendExpiring.status()).toBe(200);
    await new Promise((r) => setTimeout(r, 1500));
    const claimExpired = await request.post(`${baseUrl}/mock/email/verification/claim`, {
      data: { token: expiringToken, did: "did:web:alice.selftest" },
    });
    expect(claimExpired.status()).toBe(404);
    expect((await claimExpired.json()).error).toBe("not_found");
    const expiredInbox = await request.get(`${baseUrl}/mock/email/verification/inbox?to=${encodeURIComponent(to)}`);
    expect(expiredInbox.status()).toBe(200);
    const expiredRecord = (await expiredInbox.json()).messages.find((message: { token?: string }) => message.token === expiringToken);
    expect(expiredRecord).toBeDefined();
    expect(Date.parse(expiredRecord.expires_at)).toBeLessThanOrEqual(Date.now());

    // Happy path with a longer TTL
    const goodToken = `good-${Date.now()}`;
    await request.post(`${baseUrl}/mock/email/verification/send`, {
      data: { to, token: goodToken, ttl_seconds: 600 },
    });
    const inbox = await request.get(`${baseUrl}/mock/email/verification/inbox?to=${encodeURIComponent(to)}`);
    expect(inbox.status()).toBe(200);
    expect((await inbox.json()).messages.some((message: { token?: string }) => message.token === goodToken)).toBe(true);
    const claim = await request.post(`${baseUrl}/mock/email/verification/claim`, {
      data: { token: goodToken, did: "did:web:alice.selftest" },
    });
    expect(claim.status()).toBe(404);
    expect((await claim.json()).error).toBe("not_found");
    const replay = await request.post(`${baseUrl}/mock/email/verification/claim`, {
      data: { token: goodToken, did: "did:web:alice.selftest" },
    });
    expect(replay.status()).toBe(404);
    const retained = await request.get(`${baseUrl}/mock/email/verification/inbox?to=${encodeURIComponent(to)}`);
    expect((await retained.json()).messages.filter((message: { token?: string }) => message.token === goodToken)).toHaveLength(1);
  });

  test("mock-witness: chain validation, monotonicity, stale rejection", async ({ request }) => {
    const baseUrl = mockWitnessBaseUrl();
    test.skip(!baseUrl, "mock-witness not started for this run");

    const scid = `selftest-${Date.now()}`;
    const sign1 = await request.post(`${baseUrl}/mock/witness/sign`, {
      data: {
        scid,
        entry_hash: "h1",
        entry_number: 1,
        entry_timestamp: new Date().toISOString(),
      },
    });
    expect(sign1.status()).toBe(200);

    const sign2 = await request.post(`${baseUrl}/mock/witness/sign`, {
      data: {
        scid,
        entry_hash: "h2",
        entry_number: 2,
        prev_entry_hash: "h1",
        entry_timestamp: new Date().toISOString(),
      },
    });
    expect(sign2.status()).toBe(200);

    const badPrev = await request.post(`${baseUrl}/mock/witness/sign`, {
      data: { scid, entry_hash: "h3", entry_number: 3, prev_entry_hash: "WRONG" },
    });
    expect(badPrev.status()).toBe(409);
    expect((await badPrev.json()).error).toBe("prev_entry_hash_mismatch");

    const skipEntry = await request.post(`${baseUrl}/mock/witness/sign`, {
      data: { scid, entry_hash: "h5", entry_number: 5, prev_entry_hash: "h2" },
    });
    expect(skipEntry.status()).toBe(409);
    expect((await skipEntry.json()).error).toBe("non_monotonic_entry_number");

    const stale = await request.post(`${baseUrl}/mock/witness/sign`, {
      data: {
        scid,
        entry_hash: "h3",
        entry_number: 3,
        prev_entry_hash: "h2",
        entry_timestamp: "2024-01-01T00:00:00Z",
      },
    });
    expect(stale.status()).toBe(422);
    expect((await stale.json()).error).toBe("entry_timestamp_stale");

    const inspect = await (await request.get(`${baseUrl}/inspect`)).json();
    const chainHead = (inspect.chains as Array<{ scid: string; last_entry_number: number }>).find(
      (c) => c.scid === scid,
    );
    expect(chainHead?.last_entry_number).toBe(2);
  });

  test("mock-witness quorum: every configured witness exposes policy", async ({ request }) => {
    const baseUrls = mockWitnessQuorumBaseUrls();
    const dids = mockWitnessQuorumDids();
    test.skip(baseUrls.length < 2, "mock-witness quorum not started for this run");

    expect(dids.length).toBe(baseUrls.length);
    for (const [index, baseUrl] of baseUrls.entries()) {
      const policy = await request.get(`${baseUrl}/mock/witness/policy`);
      expect(policy.status()).toBe(200);
      const body = await policy.json();
      expect(body.witness_did).toBe(dids[index]);
      expect(body.health).toBe("healthy");
    }
  });

  test("mock-did-host: per-DID fetch counting, reset, rotation", async ({ request }) => {
    const didHost = createDidHostClient(request);
    test.skip(!didHost, "mock-did-host not started for this run");
    if (!didHost) throw new Error("mock-did-host client unavailable");

    await didHost.resetDocuments();
    const dids = await didHost.listDids();
    expect(dids.length).toBeGreaterThan(0);
    const subject = dids.find((entry) => entry.method === "did:webvh");
    expect(subject, "a did:webvh subject must be preseeded").toBeTruthy();
    if (!subject) throw new Error("no did:webvh subject");

    // Two fetches of the same document count as two authority calls.
    await didHost.resetCounts();
    expect(await didHost.getAuthorityNetworkCallCount()).toBe(0);
    const documentUrl = didHost.documentUrl(subject.did);
    expect((await request.get(documentUrl)).status()).toBe(200);
    expect((await request.get(documentUrl)).status()).toBe(200);
    const counts = await didHost.getCounts();
    expect(counts.counts[subject.did]?.document).toBe(2);
    expect(counts.total).toBe(2);

    // Reset zeroes them again.
    await didHost.resetCounts();
    expect(await didHost.getAuthorityNetworkCallCount()).toBe(0);

    // The DID-P1-C02 workhorse: a body that touches nothing passes.
    await didHost.expectNoAdditionalAuthorityCalls(async () => {}, {
      label: "no-op",
    });

    // …and a body that fetches is caught.
    let caught: unknown;
    try {
      await didHost.expectNoAdditionalAuthorityCalls(
        async () => {
          await request.get(documentUrl);
        },
        { label: "fetching body" },
      );
    } catch (error) {
      caught = error;
    }
    expect(caught, "a body that fetches the authority must fail the assertion").toBeTruthy();

    // Rotation swaps the served version without re-registering the DID.
    const rotated = await didHost.rotate(subject.did);
    expect(rotated.version_id).not.toBe(subject.version_id);
    expect(rotated.version_index).toBe(subject.version_index + 1);
    const rotatedBody = await (await request.get(documentUrl)).text();
    expect(rotatedBody).toContain("#key-2");

    await didHost.resetDocuments();
  });

  test("mock-push-gateway: register, notify, DnD suppression, blind-wake validation", async ({
    request,
  }) => {
    const baseUrl = mockPushGatewayBaseUrl();
    test.skip(!baseUrl, "mock-push-gateway not started for this run");

    await request.delete(`${baseUrl}/scenarios`);

    const pusherId = `selftest-pusher-${Date.now()}`;
    const reg = await request.post(`${baseUrl}/_arkret/edge/push/device-registrations/register`, {
      data: {
        pusher_id: pusherId,
        app_id: "selftest",
        push_key: "k",
        push_token: "t",
        device_did: "did:web:selftest-device",
        kind: "http",
      },
    });
    expect(reg.status()).toBe(200);

    const notify = await request.post(`${baseUrl}/_arkret/edge/push/notify`, {
      data: {
        pusher_id: pusherId,
        payload: { title: "selftest", body: "hello" },
        priority: "high",
      },
    });
    expect(notify.status()).toBe(200);
    const notifyBody = await notify.json();
    expect(notifyBody.delivered).toBe(true);
    expect(typeof notifyBody.delivery_receipt).toBe("string");
    expect(notifyBody.delivery_receipt.split(".").length).toBe(3);

    // Blind-wake payload MUST not contain plain content.
    const blindBad = await request.post(`${baseUrl}/_arkret/edge/push/notify`, {
      data: {
        pusher_id: pusherId,
        blind_wake: true,
        payload: { body: "leaked plaintext" },
      },
    });
    // Mock rejects forbidden plaintext keys in blind-wake mode.
    expect([400, 422]).toContain(blindBad.status());

    const inbox = await (await request.get(`${baseUrl}/mock/push/inbox?pusher_id=${pusherId}`)).json();
    expect(inbox.pusher_id).toBe(pusherId);
    expect(Array.isArray(inbox.pushes)).toBe(true);
    expect(inbox.pushes.length).toBeGreaterThanOrEqual(1);

    const jwks = await (await request.get(`${baseUrl}/jwks`)).json();
    expect(jwks.keys?.[0]?.kid).toBe("mock-push-gateway-key-1");
  });

  test("mock-applet-registry: signed applet package", async ({
    request,
  }) => {
    const baseUrl = mockAppletRegistryBaseUrl();
    test.skip(!baseUrl, "mock-applet-registry not started for this run");

    const namespace = `selftest-${Date.now()}`;
    const signed = await request.post(`${baseUrl}/sign-package`, {
      data: {
        namespace,
        requested_scopes: ["ak.message.create"],
      },
    });
    expect(signed.status()).toBe(200);
    const body = await signed.json();
    expect(body.package_digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(body.applet_package.schema).toBe("ak.schema.applet_package.v1");
    expect(Object.keys(body).sort()).toEqual([
      "applet_package", "package_digest", "service_id_document", "signing_did",
    ]);
    expect(body.applet_package).not.toHaveProperty("bot_actor_id");
    expect(body.applet_package).not.toHaveProperty("applet_actor_id");
    expect(body.applet_package.claimed_profiles).toContain("ak.profile.applet_service.v1");
    expect(body.applet_package.service_id).not.toBe(body.applet_package.controller_principal_id);
    expect(body.applet_package.requested_scopes).toContain("ak.message.create");
    expect(Array.isArray(body.applet_package.endpoint_policy?.endpoints)).toBe(true);
    expect(body.applet_package.endpoint_policy.endpoints).toContainEqual({
      method: "POST",
      path: "/_arkret/edge/applets/configurations/execute",
      authentication_kind: "webhook_signature",
    });
    for (const [method, path] of [
      ["POST", "/_arkret/edge/applets/transactions"],
      ["POST", "/_arkret/edge/applets/actors/resolve"],
      ["GET", "/_arkret/edge/applets/realms/{realm_id_or_alias}"],
    ]) {
      expect(body.applet_package.endpoint_policy.endpoints).toContainEqual({
        method, path, authentication_kind: "webhook_signature",
      });
    }
    expect(body.applet_package.endpoint_set).toBeUndefined();
    expect(body.applet_package.signals_subscribed).toBe(false);
    expect(body.applet_package.receive_ephemeral).toBeUndefined();
    expect(body.applet_package.webhook_signature_policy.accepted_signature_algorithms).toContain("ed25519");
    expect(body.applet_package.ghost_policy.enabled).toBe(true);
    expect(body.applet_package.delegation_policy.enabled).toBe(false);
    expect(body.applet_package.e2ee_policy.enabled).toBe(false);
    expect(body.applet_package.registration_epoch_evidence).toBeUndefined();
    // Closed mock responses must not expose the retired evidence sibling. The
    // Applet E2E derives it from the DID operation and places it only in the
    // caller-signed registration Event manifest.
    expect(body.registration_epoch_evidence).toBeUndefined();
    expect(projectDidToCoreId(body.service_id_document.id)).toBe(body.applet_package.service_id);
    const keyRef = body.applet_package.webhook_signature_policy.key_ref;
    expect(body.service_id_document.verificationMethod).toEqual([{
      id: keyRef,
      controller: body.service_id_document.id,
      type: "Multikey",
      publicKeyMultibase: expect.stringMatching(/^z6Mk[1-9A-HJ-NP-Za-km-z]+$/),
    }]);
    expect(body.service_id_document.assertionMethod).toEqual([keyRef]);

    const identity = await (await request.get(`${baseUrl}/identity`)).json();
    expect(typeof identity.did).toBe("string");
    expect(body.signing_did).toBe(identity.did);
    expect(body.applet_package.controller_principal_id).toBe(projectDidToCoreId(identity.did));
    const { proof, ...sealedPackage } = body.applet_package;
    const { package_digest, registration_epoch, ...packageBody } = sealedPackage;
    expect(registration_epoch).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(package_digest).toBe(body.package_digest);
    expect(package_digest).toBe(`sha256:${sha256CanonicalJson(packageBody)}`);
    expect(Object.keys(proof).sort()).toEqual(["created_at", "signature", "verification_method"]);
    expect(proof.verification_method.split("#")[0]).toBe(identity.did);
    const { signature, ...metadata } = proof;
    const publicKey = createPublicKey({ key: identity.public_jwk, format: "jwk" });
    const context = "ak.applet_package_proof.v1";
    const signedBytes = (value: unknown) => Buffer.from(context + "\n" + canonicalJson({
      context, payload_digest: `sha256:${sha256CanonicalJson(value)}`,
      applet_id: sealedPackage.applet_id, controller_principal_id: sealedPackage.controller_principal_id,
      ...metadata,
    }), "utf8");
    expect(verify(null, signedBytes(sealedPackage), publicKey, Buffer.from(signature, "base64url"))).toBe(true);
    expect(verify(null, signedBytes({
      ...sealedPackage,
      requested_scopes: [...sealedPackage.requested_scopes, "ak.realm.admin"],
    }), publicKey, Buffer.from(signature, "base64url"))).toBe(false);
  });
  test("mock-mimi-facade: bob_mimi join, fallback/deferred, content quarantine", async ({
    request,
  }) => {
    const facade = createMimiFacadeClient(request);
    test.skip(!facade, "mock-mimi-facade not started for this run");
    // The skip above runs at runtime; narrow the static type for the calls below.
    if (!facade) throw new Error("mock-mimi-facade client unavailable");

    await facade.reset();
    const identity = await (await request.get(`${facade.baseUrl}/identity`)).json();
    expect(identity.did).toBe(facade.facadeDid ?? "did:web:mimi-facade.joint-e2e.local");
    expect(identity.identities.some((entry: { mimi_handle: string }) => entry.mimi_handle === "bob_mimi")).toBe(true);

    const stamp = Date.now();
    const realmId = `ak:realm:mimi-selftest:${stamp}`;
    const roomBindingId = `mimi-room-selftest-${stamp}`;
    const join = await facade.createJoinRequest({
      room_binding_id: roomBindingId,
      mimi_handle: "bob_mimi",
    });
    expect(join.status).toBe("pending");
    expect(join.origin).toBe("mimi");

    const approval = await facade.approveJoin({
      realm_id: realmId,
      room_binding_id: roomBindingId,
      join_request_id: String(join.join_request_id),
    });
    expect(approval.status).toBe("approved");
    expect(String(approval.pairwise_did)).toMatch(/^did:pairwise:/);
    expect(approval.source).toBe("mimi");

    const delivered = await facade.sendOutbound({
      realm_id: realmId,
      room_binding_id: roomBindingId,
      sender_did: "did:web:alice.selftest",
      content_kind: "m.text",
      content: { body: "hello MIMI" },
    });
    expect(delivered.status).toBe(200);
    expect(delivered.body.status).toBe("delivered");
    expect(String(delivered.body.mimi_event_id)).toMatch(/^mimi:event:/);

    await facade.configure({ unavailable: true });
    const deferred = await facade.sendOutbound({
      realm_id: realmId,
      room_binding_id: roomBindingId,
      sender_did: "did:web:alice.selftest",
      content_kind: "m.text",
      content: { body: "local persist, MIMI deferred" },
    });
    expect(deferred.status).toBe(503);
    expect(deferred.body.status).toBe("deferred");
    expect(deferred.body.deferred_reason).toBe("mimi_facade_unavailable");
    await facade.configure({ unavailable: false });

    const accepted = await facade.injectInbound({
      realm_id: realmId,
      room_binding_id: roomBindingId,
      mimi_handle: "bob_mimi",
      content_kind: "m.text",
      content: { body: "bob says hi" },
    });
    expect(accepted.status).toBe(200);
    expect(accepted.body.status).toBe("accepted");
    expect(String(accepted.body.mimi_event_hint)).toMatch(/^mimi:event:/);

    const quarantined = await facade.injectInbound({
      realm_id: realmId,
      room_binding_id: roomBindingId,
      mimi_handle: "bob_mimi",
      content_kind: "m.location.share.live",
      content: { lat: 39.9, lon: 116.4 },
    });
    expect(quarantined.status).toBe(202);
    expect(quarantined.body.status).toBe("quarantined");
    expect(quarantined.body.unknown_content_kind).toBe("m.location.share.live");

    const inspect = await facade.inspect();
    const kinds = inspect.kinds as Record<string, unknown[]>;
    expect(kinds.join_requests.length).toBeGreaterThanOrEqual(1);
    expect(kinds.approvals.length).toBeGreaterThanOrEqual(1);
    expect(kinds.outbound.length).toBeGreaterThanOrEqual(2);
    expect(kinds.inbound.length).toBeGreaterThanOrEqual(1);
    expect(kinds.quarantine.length).toBeGreaterThanOrEqual(1);
  });
});

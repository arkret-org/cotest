import { createPublicKey, verify } from "node:crypto";
import { signRegistryPackage } from "../extensions/applet-bridge-package";
import { expect, test } from "../../helpers/arkret-test";
import {
  mockAppletRegistryBaseUrl,
  mockEmailBaseUrl,
} from "../../helpers/env";
import { canonicalJson, projectDidToCoreId, sha256CanonicalJson } from "../../helpers/coland-api";

test.describe("harness mocks selftest @fully-implemented", () => {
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

  test("mock-applet-registry: signed applet package", async ({
    request,
  }) => {
    const baseUrl = mockAppletRegistryBaseUrl();
    test.skip(!baseUrl, "mock-applet-registry not started for this run");

    const namespace = `selftest-${Date.now()}`;
    const { body } = await signRegistryPackage(request, baseUrl!, {
      namespace,
      requested_scopes: ["ak.message.create"],
    });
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
});

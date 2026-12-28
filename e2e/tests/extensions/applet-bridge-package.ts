import { encodeEd25519PubkeyMultibase } from "../../helpers/encoding";
import { expect, type APIRequestContext } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { canonicalTimestamp, projectDidToCoreId, uuidV7 } from "../../helpers/coland-api";
import { buildWebvhGenesisEntry, generateWebvhKey } from "../../helpers/webvh-api";
import { type SignedPackage, buildRealmActorIdentity } from "./applet-bridge-material";


export async function signPackage(
  request: APIRequestContext,
  registryBase: string,
  data: Record<string, unknown>,
  options: { dropResponseAfterPersistence?: boolean } = {},
): Promise<SignedPackage> {
  const botBuilt = await buildRealmActorIdentity(request,colandBaseUrl(),`applet-bot-${uuidV7()}`);
  const signed = await signRegistryPackage(request, registryBase, {
    ...data,
    requested_scopes: [...new Set([...(data.requested_scopes as string[] ?? data.requested_capabilities as string[] ?? data.capabilities as string[] ?? ["ak.message.create"]), "ak.applet.bot.provision"])],
  }, options);
  return {
    ...signed.body,
    service_id_operation: signed.service_id_operation,
    bot_actor_operation: botBuilt,
    service_signing_private_key: signed.service_signing_private_key,
  };
}

export async function signRegistryPackage(
  request: APIRequestContext,
  registryBase: string,
  data: Record<string, unknown>,
  options: { dropResponseAfterPersistence?: boolean } = {},
) {
  const serviceSigningKey = generateWebvhKey();
  const versionTime = canonicalTimestamp();
  const servicePublicJwk = {
    crv: "Ed25519",
    kty: "OKP",
    x: serviceSigningKey.publicKey.toString("base64url"),
  };
  const built = buildWebvhGenesisEntry({
    baseUrl: registryBase,
    localId: `applet-${uuidV7()}`,
    rootKey: generateWebvhKey(),
    nextRootKey: generateWebvhKey(),
    versionTime,
    document: (did) => ({
      "@context": ["https://www.w3.org/ns/did/v1"],
      id: did,
      verificationMethod: [{
        id: `${did}#applet-service-key`,
        type: "Multikey",
        controller: did,
        publicKeyMultibase: encodeEd25519PubkeyMultibase(serviceSigningKey.publicKey),
      }],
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
  const requestedWebhookAuth =
    data.webhook_signature_policy && typeof data.webhook_signature_policy === "object"
      ? (data.webhook_signature_policy as Record<string, unknown>)
      : {};
  const requestOptions = {
    // Only this durable, keyed fixture operation can safely retry a reset.
    headers: {
      "Idempotency-Key": uuidV7(),
      ...(options.dropResponseAfterPersistence
        ? { "x-cotest-drop-sign-package-response": "1" }
        : {}),
    },
    maxRetries: 1,
    data: {
      ...data,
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
    body: await response.json(),
    service_id_operation: built,
    service_signing_private_key: serviceSigningKey.privateKey,
  };
}

// Deep-clone a controller-signed package and mutate its `applet_package` body
// WITHOUT re-sealing or re-signing, so the submitted bytes diverge from what the
// sealed `package_digest` / controller proof cover. Used by the COTEST-SEC-02
// production-mode signature negative tests.
export function tamperSignedPackage(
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

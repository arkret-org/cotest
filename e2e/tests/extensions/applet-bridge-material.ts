import { createHash, type KeyObject } from "node:crypto";
import { ed25519PrivateKeySeedB64url } from "../../helpers/encoding";
import { expect, test, type APIRequestContext } from "../../helpers/arkret-test";
import { mockAppletRegistryBaseUrl, colandBaseUrl } from "../../helpers/env";
import { canonicalEventTimestamp, canonicalTimestamp, canonicalJson, cotestWire, sdkEventEnvelopeProof, projectDidToCoreId, typedId } from "../../helpers/coland-api";
import { generateWebvhKey, submitPrincipalGenesisEntry, type BuiltWebvhGenesis } from "../../helpers/webvh-api";
import type { ActorId, AppletInstallResponseBody } from "../../helpers/generated/spec-wire-objects";


export type SignedPackage = {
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
export type AppletRegistration = {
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

export type ManagedActorId = Extract<ActorId, { kind: "realm" }>;

export type RealmActorIdentity = BuiltWebvhGenesis & { control_seed_b64url: string };

export async function buildRealmActorIdentity(request: APIRequestContext, baseUrl: string, localId: string): Promise<RealmActorIdentity> {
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

export function managedActorId(identity: BuiltWebvhGenesis, realmId: string): ManagedActorId {
  return { kind: "realm", realm_actor_id: {
    realm_id: realmId, principal_id: projectDidToCoreId(identity.did),
  } };
}

export function botActorId(signed: SignedPackage, realmId: string): ManagedActorId {
  if (!signed.bot_actor_operation) throw new Error("Bot identity is absent");
  return managedActorId(signed.bot_actor_operation, realmId);
}

export function requireMockAppletRegistry(): string {
  const registryBase = mockAppletRegistryBaseUrl();
  test.skip(!registryBase, "mock-applet-registry not started for this run");
  if (!registryBase) {
    throw new Error("mock-applet-registry not started");
  }
  return registryBase;
}

export type GhostInstallAuthority = {
  adminGrantId: string;
  namespace: { protocol: string; instance_id: string };
};

export function compareCanonical(a:unknown,b:unknown):number{
  return Buffer.compare(Buffer.from(canonicalJson(a)),Buffer.from(canonicalJson(b)));
}

export function appletRegistrationPayload(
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
  const methods = operation.didDocument.verificationMethod;
  const assertions = operation.didDocument.assertionMethod;
  if (!Array.isArray(methods) || methods.length !== 1 ||
      methods[0]?.id !== verificationMethod || methods[0].controller !== operation.did ||
      methods[0].type !== "Multikey" || typeof methods[0].publicKeyMultibase !== "string" ||
      !Array.isArray(assertions) || !assertions.includes(verificationMethod)) {
    throw new Error("Applet service DID document must authorize the exact fixture webhook key");
  }
  const publicKeyMaterial = methods[0].publicKeyMultibase;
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



export function requiredAppletServiceDid(signed: SignedPackage): string {
  const did = signed.service_id_operation?.did;
  if (!did) {
    throw new Error("Applet service proof requires the formal service DID operation");
  }
  return did;
}

export async function publishAppletServiceIdDocument(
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

export function installRegistrationFromResponse(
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

export function typedAppletId(): string {
  return typedId("applet");
}

export function canonicalHash(value: unknown): string {
  return `sha256:${createHash("sha256").update(canonicalJson(value)).digest("hex")}`;
}

export function authoringRequestUnsigned(
  request: Record<string, unknown>,
): Record<string, unknown> {
  // The request proof binds the closed authoring request without its proof
  // member; managed creation has no installation plan digest.
  const { proof: _proof, ...unsigned } = request;
  return unsigned;
}

export function appletEventProof(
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

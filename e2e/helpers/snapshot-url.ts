import type { Request } from "@playwright/test";

export function snapshotBody(realmId: string) {
  // Audited Self reads must request the original authority proof on first observation.
  return { stream_ref: { kind: "realm", realm_id: realmId }, include_authority_signatures: true };
}

export function requestedSnapshotRealm(request: Request): string | undefined {
  if (request.method() !== "POST") return undefined;
  try {
    const stream = request.postDataJSON()?.stream_ref;
    return stream?.kind === "realm" && typeof stream.realm_id === "string"
      ? stream.realm_id : undefined;
  } catch {
    return undefined;
  }
}

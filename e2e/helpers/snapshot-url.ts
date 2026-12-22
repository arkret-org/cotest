import type { Request } from "@playwright/test";

export function snapshotBody(realmId: string) {
  // Audited Self reads must request the original authority proof on first observation.
  // Playwright stringifies this fixed shape in insertion order. Keep both levels in JCS order.
  return { include_authority_signatures: true, stream_ref: { kind: "realm", realm_id: realmId } };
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

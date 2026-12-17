import type { Request } from "@playwright/test";

export function snapshotBody(realmId: string) {
  return { stream_ref: { kind: "realm", realm_id: realmId } };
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

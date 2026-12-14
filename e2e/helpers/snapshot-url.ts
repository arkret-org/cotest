// StreamRef is one RFC 8785 query value. Both keys are in canonical order.
export function snapshotQuery(realmId: string): string {
  return new URLSearchParams({
    stream_ref: JSON.stringify({ kind: "realm", realm_id: realmId }),
  }).toString();
}

export function requestedSnapshotRealm(url: URL): string | undefined {
  const selectors = url.searchParams.getAll("stream_ref");
  if (selectors.length !== 1) return undefined;
  try {
    const stream = JSON.parse(selectors[0]);
    return stream?.kind === "realm" && typeof stream.realm_id === "string"
      ? stream.realm_id : undefined;
  } catch {
    return undefined;
  }
}

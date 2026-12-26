import { randomBytes } from "node:crypto";
import type { APIRequestContext, Response } from "@playwright/test";
import { canonicalJson, cotestWire, sha256CanonicalJson } from "./coland-api/wire-client";
import { authHeaders } from "./coland-api/request";
import { colandBaseUrl, colandServiceDid, colandServiceId, colandServiceResolution, configuredServerKeys } from "./env";
import { requestedSnapshotRealm } from "./snapshot-url";

type Json = Record<string, any>;
type VerifiedRow = Json & { selector: Json & { kind: string } };
type PageHeaders = string | ((url: string) => Record<string, string>);
const path = "/_arkret/self/realm-state-snapshots/";
const maxPages = 4096;

function check(ok: unknown, message: string): asserts ok {
  if (!ok) throw new Error(`Invalid Realm snapshot: ${message}`);
}

function checkManifest(manifest: Json, realm: string) {
  check(manifest?.realm_id === realm && !Object.hasOwn(manifest, "snapshot_kind"), "unexpected Realm or undeclared snapshot kind");
  check(typeof manifest.snapshot_id === "string" && /^ak:realm_snapshot:[A-Za-z0-9_-]{44}$/.test(manifest.snapshot_id), "invalid identity");
  check(Array.isArray(manifest.page_digests) && manifest.page_digests.length > 0
    && manifest.page_digests.length <= maxPages, "invalid page count");
}

function checkPage(manifest: Json, page: Json, index: number) {
  check(page?.snapshot_id === manifest.snapshot_id && page.page_index === index
    && Array.isArray(page.entries), "page identity or ordering mismatch");
  check(index < manifest.page_digests.length, "extra page");
  check((index + 1 < manifest.page_digests.length) === ("next_cursor" in page), "cursor termination mismatch");
}

function cursorValue(value: unknown, seen: Set<string>) {
  check(typeof value === "string" && /^ak:cursor:[A-Za-z0-9_-]{1,5462}$/.test(value) && !seen.has(value),
    "invalid or repeated cursor");
  seen.add(value);
  return value;
}

export function snapshotByIdUrl(baseUrl: string, snapshotId: string) {
  return `${baseUrl}${path}${encodeURIComponent(snapshotId)}?include_authority_signatures=true`;
}

// Keep the original first response intact. Only follow opaque cursors at the
// caller's original Station, never at an endpoint supplied in the response.
export async function downloadSnapshot(request: APIRequestContext, baseUrl: string, auth: PageHeaders,
  realm: string, first: unknown, remaining?: () => number) {
  const snapshot = first as Json;
  const manifest = snapshot?.manifest;
  checkManifest(manifest, realm);
  check(typeof manifest.signature?.verification_method === "string"
    && typeof manifest.signature.signature === "string", "missing requested authority signature");
  check(("page" in snapshot) !== ("next_cursor" in snapshot), "invalid first response");
  const pages: Json[] = [];
  const seen = new Set<string>();
  let index = 0;
  if ("page" in snapshot) checkPage(manifest, snapshot.page, index++);
  let next = snapshot.page?.next_cursor ?? snapshot.next_cursor;
  while (index < manifest.page_digests.length) {
    const url = new URL(snapshotByIdUrl(baseUrl, manifest.snapshot_id));
    url.searchParams.set("cursor", cursorValue(next, seen));
    const target = url.toString();
    const response = await request.get(target, {
      headers: typeof auth === "string" ? authHeaders(auth, "GET", target) : auth(target),
      timeout: remaining?.(), maxRedirects: 0,
    });
    check(response.status() === 200, `page ${index} HTTP ${response.status()}`);
    const page = await response.json();
    checkPage(manifest, page, index++);
    pages.push(page);
    next = page.next_cursor;
  }
  return { snapshot, pages };
}

export async function verifiedSnapshot(request: APIRequestContext, baseUrl: string, auth: PageHeaders,
  realm: string, first: unknown, remaining?: () => number) {
  const { snapshot, pages } = await downloadSnapshot(request, baseUrl, auth, realm, first, remaining);
  const manifest = snapshot.manifest;
  // A replica retains the governing Station's signature. Use its DID only
  // to select a configured candidate, then authenticate the original cut.
  const did = manifest.signature?.verification_method?.split("#")[0];
  const candidates = configuredServerKeys().filter(key => colandServiceDid(key) === did);
  check(candidates.length === 1, "ambiguous or unknown signing Station");
  const candidate = candidates[0]!;
  const authorityRequest = { realm_id: realm, nonce: randomBytes(32).toString("base64url") };
  const [authority, resolution] = await Promise.all([
    request.post(`${colandBaseUrl(candidate)}/_arkret/open/realm-authority-bundles/resolve`, {
      headers: { "content-type": "application/json" }, data: canonicalJson(authorityRequest), timeout: remaining?.(),
    }),
    request.get(colandServiceResolution(candidate).resolution_url, { timeout: remaining?.() }),
  ]);
  check(authority.status() === 200 && resolution.status() === 200, "authority evidence unavailable");
  const authorityBundle = await authority.json();
  const result = cotestWire<{ verified: boolean; current_state_entries?: VerifiedRow[] }>("verify-realm-state-snapshot", {
    snapshot, pages, materialize: true, expected_snapshot_id: manifest.snapshot_id,
    authority_request: authorityRequest, authority_bundle: authorityBundle,
    trusted_service_id: colandServiceId(candidate), service_resolution: await resolution.json(),
  });
  check(result.verified && Array.isArray(result.current_state_entries)
    && String(result.current_state_entries.length) === manifest.total_entry_count, "SDK rejected signed cut or row count");
  return { manifest, entries: result.current_state_entries, authorityBundle };
}

// The local creator vault stores compact arrays, not HTTP response envelopes.
export function storedSnapshotRows(stored: Json, realm: string): Json[] {
  const manifest = stored?.manifest;
  checkManifest(manifest, realm);
  check(Array.isArray(stored.pages) && stored.pages.length === manifest.page_digests.length,
    "incomplete stored snapshot");
  const rows: Json[] = [];
  for (const [index, entries] of stored.pages.entries()) {
    check(Array.isArray(entries) && manifest.page_digests[index] === `sha256:${sha256CanonicalJson(entries)}`,
      "page digest mismatch");
    for (const row of entries) rows.push(row);
  }
  check(String(rows.length) === manifest.total_entry_count, "stored row count mismatch");
  return rows;
}

// Passive workflow diagnostics: observe the application's own page chain
// without issuing extra reads or treating a partial cut as evidence of absence.
export function observeSnapshotPages() {
  type Cut = { manifest: Json; pages: Json[][]; seen: Set<string>; origin: string };
  const pending = new Map<string, Cut>();
  let queue = Promise.resolve();
  async function observe(response: Response) {
    const url = new URL(response.url());
    const head = url.pathname === path + "head/resolve";
    const body = await response.json().catch(() => undefined);
    if (!body) return;
    let cut: Cut;
    if (head) {
      const realm = requestedSnapshotRealm(response.request());
      if (!realm) return;
      checkManifest(body.manifest, realm);
      check(("page" in body) !== ("next_cursor" in body), "invalid observed first response");
      cut = { manifest: body.manifest, pages: [], seen: new Set(), origin: url.origin };
    } else {
      const cursor = url.searchParams.get("cursor");
      if (!cursor) return;
      const prior = pending.get(cursor);
      if (!prior) return;
      check(url.origin === prior.origin
        && decodeURIComponent(url.pathname.slice(path.length)) === prior.manifest.snapshot_id,
        "continuation target changed");
      pending.delete(cursor);
      cut = prior;
    }
    const page = head ? body.page : body;
    if (page !== undefined) {
      checkPage(cut.manifest, page, cut.pages.length);
      cut.pages.push(page.entries);
    }
    if (cut.pages.length < cut.manifest.page_digests.length) {
      const cursor = cursorValue(page?.next_cursor ?? body.next_cursor, cut.seen);
      pending.set(cursor, cut);
      return;
    }
    const realm = cut.manifest.realm_id as string;
    return { realm, entries: storedSnapshotRows(cut, realm) };
  }
  return async (response: Response) => {
    if (response.status() !== 200 || !new URL(response.url()).pathname.startsWith(path)) return;
    const result = queue.then(() => observe(response));
    queue = result.then(() => {}, () => {});
    return result;
  };
}

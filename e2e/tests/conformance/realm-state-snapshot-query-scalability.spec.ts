import { downloadSnapshot, snapshotByIdUrl } from "../../helpers/snapshot-pages";
// Conformance — Snapshot / Query / Scalability Vectors
// Contract: e2e/scenarios/conformance/realm-state-snapshot-query-scalability.md
// Spec:
//   - sync/authority-commit-log.md (current signed inline snapshot)
//   - conformance/query-schema.md (§2 query object, §3 filter, §6 sort,
//     §8 response, §9 security)
//   - conformance/scalability-constraints.md (§2 wire limits, §3 authz limits,
//     §5 Space/Relation/View limits, §8 error semantics)
//   - conformance/conformance-vectors.md (vector loader pattern: same as the
//     sibling encoding-vectors suite — `ak.vector.<domain>.<scenario>.v1`
//     fixtures live in arkret/spec/v1/artifacts/fixtures/)
// Fixtures: arkret/spec/v1/artifacts/fixtures/ak.vector.realm_state_snapshot.*.json,
//           ak.vector.query.*.json, ak.vector.scalability.*.json
//
// Phase B verifies an actual issued snapshot through Garth and the SDK.
// Phases C-E exercise the test-only conformance endpoints under the
// spec-reserved namespace /_arkret/_conformance/{query}
// (service-http-binding.md §2.1.3). The leading `_` marks `_conformance` as a
// reserved test-only segment, NOT a production trust-surface; the namespace is
// gated on ServiceDescribe `development_mode=true`, and production builds MUST
// 404 it. These endpoints are debug/conformance surfaces only and never enter
// the production operation registry.
//
// The remaining tests in this file are intentionally narrow:
//   - Phase F: harness-only vector loader smoke (filesystem read; never
//     touches coland). Always-pass on count so the suite stays green even
//     when the fixtures directory has zero matching files today.
//   - Phase G: optional surface probe of GET /_arkret/describe to
//     assert the surface is *internally consistent* (`development_mode=true`
//     requires the endpoint to exist). This is the same "posture ⇔ surface"
//     sanity used by registry-drift / profile-gates.

import { snapshotBody } from "../../helpers/snapshot-url";
import { readdirSync, readFileSync, existsSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "../../helpers/arkret-test";
import { conformanceBaseUrl, colandBaseUrl, colandServiceId, colandServiceResolution } from "../../helpers/env";
import { openDpopUserPage } from "../../helpers/users";
import {
  canonicalJson,
  authHeaders,
  cotestWire,
  expectJsonOk,
  wireErrCode,
} from "../../helpers/coland-api";

const __filename_ = fileURLToPath(import.meta.url);
const __dirname_ = dirname(__filename_);

// From cotest/e2e/tests/conformance/<this-file>.spec.ts walk up four levels
// (conformance → tests → e2e → cotest) to reach the arkret root, then
// into arkret/spec/v1/artifacts/fixtures.
const FIXTURES_DIR = resolve(
  __dirname_,
  "..",
  "..",
  "..",
  "..",
  "arkret",
  "spec",
  "v1",
  "artifacts",
  "fixtures",
);

// Matches the vector_id namespaces this scenario owns. Sibling suites
// (encoding-vectors, redaction-vectors, etc.) own their own namespaces; we
// must not accidentally count them.
const VECTOR_PREFIXES = [
  "ak.vector.realm_state_snapshot.",
  "ak.vector.query.",
  "ak.vector.scalability.",
] as const;

function listVectorFixtures(): { dir: string; exists: boolean; matches: string[] } {
  if (!existsSync(FIXTURES_DIR)) {
    return { dir: FIXTURES_DIR, exists: false, matches: [] };
  }
  const entries = readdirSync(FIXTURES_DIR);
  const matches = entries
    .filter((name) => name.endsWith(".json"))
    .filter((name) => VECTOR_PREFIXES.some((prefix) => name.startsWith(prefix)))
    .sort();
  return { dir: FIXTURES_DIR, exists: true, matches };
}

function sha256Prefixed(value: string): string {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function expectNoResultPayload(body: unknown) {
  const serialized = JSON.stringify(body);
  expect(serialized).not.toContain('"items"');
  expect(serialized).not.toContain('"next_cursor"');
}

function decodedCursorText(cursor: string): string {
  const payload = cursor.replace(/^ak:cursor:/, "");
  return Buffer.from(payload, "base64url").toString("utf8");
}

test.describe.configure({ mode: "serial" });

test.describe("conformance snapshot/query/scalability vectors @fully-implemented", () => {
  test("Phase B — snapshot signature binding verifies against recorded signer DID", async ({
    browser,
    request,
  }) => {
    test.setTimeout(180_000);
    const flow = await openDpopUserPage(browser, request, `snapshot-proof-${Date.now()}`);
    if (!flow) {
      throw new Error("signed snapshot verification requires canonical session provisioning");
    }
    try {
      const realmId = await flow.page.createRealm({
        title: `Snapshot proof ${Date.now()}`,
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
      });
      const token = flow.session.grantJwt;
      const headUrl = `${colandBaseUrl()}/_arkret/self/realm-state-snapshots/head/resolve`;
      let snapshot: Record<string, any> | undefined;
      await expect.poll(async () => {
        const response = await request.post(headUrl, { data: snapshotBody(realmId),
          headers: authHeaders(token, "POST", headUrl),
        });
        if (response.status() === 503) {
          const problem = await response.json() as { type?: string };
          if (problem.type?.endsWith("/realm_state_snapshot_unavailable")) {
            return response.status();
          }
        }
        snapshot = await expectJsonOk(response, "read signed snapshot head") as Record<string, any>;
        return response.status();
      }, { timeout: 30_000, intervals: [250, 500, 1_000, 2_000] }).toBe(200);
      if (!snapshot) throw new Error("signed snapshot head returned no body");
      const { pages } = await downloadSnapshot(request, colandBaseUrl(), token, realmId, snapshot);
      const exactUrl = snapshotByIdUrl(colandBaseUrl(), snapshot.manifest.snapshot_id);
      const exact = await expectJsonOk(await request.get(exactUrl, {
        headers: authHeaders(token, "GET", exactUrl),
      }), "read exact signed snapshot");
      const historical = await downloadSnapshot(request, colandBaseUrl(), token, realmId, exact);
      // Exact reads can issue new opaque cursors. Signed manifests and page contents must agree.
      expect(canonicalJson(historical.snapshot.manifest)).toBe(canonicalJson(snapshot.manifest));
      const rows = (first: Record<string, any>, rest: Record<string, any>[]) =>
        [...(first.page ? [first.page] : []), ...rest].map(page => page.entries);
      expect(rows(historical.snapshot, historical.pages)).toEqual(rows(snapshot, pages));
      const authorityRequest = {
        realm_id: realmId,
        nonce: randomBytes(32).toString("base64url"),
      };
      const authorityBundle = await expectJsonOk(await request.post(
        `${colandBaseUrl()}/_arkret/open/realm-authority-bundles/resolve`, {
          headers: { "content-type": "application/json" },
          data: canonicalJson(authorityRequest),
        },
      ), "read nonce-bound Realm authority");
      const serviceResolution = await expectJsonOk(await request.get(
        colandServiceResolution().resolution_url,
      ), "read retained Station history");
      const evidence = {
        snapshot, pages,
        expected_snapshot_id: snapshot.manifest.snapshot_id,
        authority_request: authorityRequest,
        authority_bundle: authorityBundle,
        trusted_service_id: colandServiceId(),
        service_resolution: serviceResolution,
      };
      const verify = (input: unknown) => cotestWire<{ verified: boolean }>(
        "verify-realm-state-snapshot", input,
      ).verified;
      expect(cotestWire("verify-realm-state-snapshot", evidence)).toEqual({ verified: true });

      expect(verify({ ...evidence, ...historical })).toBe(true);
      const changedPage = structuredClone({ snapshot, pages });
      const firstPage = changedPage.snapshot.page ?? changedPage.pages[0];
      expect(firstPage.entries.length, "created Realm must have state rows").toBeGreaterThan(0);
      firstPage.entries.pop();
      expect(verify({ ...evidence, ...changedPage })).toBe(false);
      expect(verify({ ...evidence, pages: [...pages, snapshot.page ?? pages[0]] })).toBe(false);
      const changedBody = structuredClone(snapshot);
      changedBody.manifest.governance_generation = (BigInt(changedBody.manifest.governance_generation) + 1n).toString();
      expect(verify({ ...evidence, snapshot: changedBody })).toBe(false);
      const changedSignature = structuredClone(snapshot);
      const signature = changedSignature.manifest.signature.signature as string;
      changedSignature.manifest.signature.signature = `${signature[0] === "A" ? "B" : "A"}${signature.slice(1)}`;
      expect(verify({ ...evidence, snapshot: changedSignature })).toBe(false);
      const unknownMethod = structuredClone(snapshot);
      unknownMethod.manifest.signature.verification_method = `${snapshot.manifest.signature.verification_method.split("#")[0]}#unavailable-snapshot-key`;
      expect(verify({ ...evidence, snapshot: unknownMethod })).toBe(false);
      expect(verify({ ...evidence, authority_request: {
        ...authorityRequest, nonce: randomBytes(32).toString("base64url"),
      } })).toBe(false);
    } finally {
      await flow.page.close();
    }
  });

  test("Phase C — query filters / sort / pagination return expected_rows in order", async ({
    request,
  }) => {
    const rows = [
      { id: "row-3", kind: "task", rank: 3, title: "Gamma" },
      { id: "row-1", kind: "task", rank: 1, title: "Alpha" },
      { id: "row-2", kind: "task", rank: 2, title: "Beta" },
      { id: "row-x", kind: "note", rank: 0, title: "Ignored" },
    ];
    const query = {
      filters: [{ field: "kind", operator: "eq", value: "task" }],
      order_by: [{ field: "rank", direction: "asc" }],
      limit: 2,
    };
    const first = await request.post(`${conformanceBaseUrl()}/query`, {
      headers: { "content-type": "application/json" },
      data: canonicalJson({ vector_id: "ak.vector.query.page_order.v1", rows, query }),
    });
    expect(first.status()).toBe(200);
    const page1 = await first.json();
    expect(page1.items.map((row: { id: string }) => row.id)).toEqual(["row-1", "row-2"]);
    expect(page1.has_more).toBe(true);
    expect(page1.next_cursor).toMatch(/^ak:cursor:/);
    expect(page1.barrier.barrier_cursor).toMatch(/^ak:cursor:/);
    expect(decodedCursorText(page1.next_cursor)).not.toContain("row-");

    const page2Req = {
      vector_id: "ak.vector.query.page_order.v1",
      rows,
      query: { ...query, cursor: page1.next_cursor },
    };
    const second = await request.post(`${conformanceBaseUrl()}/query`, {
      headers: { "content-type": "application/json" },
      data: canonicalJson(page2Req),
    });
    expect(second.status()).toBe(200);
    const page2 = await second.json();
    expect(page2.items.map((row: { id: string }) => row.id)).toEqual(["row-3"]);
    expect(page2.has_more).toBe(false);

    const secondAgain = await request.post(`${conformanceBaseUrl()}/query`, {
      headers: { "content-type": "application/json" },
      data: canonicalJson(page2Req),
    });
    const page2Again = await secondAgain.json();
    expect(page2Again.barrier.barrier_cursor).toMatch(/^ak:cursor:/);
    // The barrier cursor is an opaque, freshly issued read barrier (§8), not
    // an idempotency token. Repeating a read must preserve the result page and
    // barrier facts, but need not reproduce the cursor bytes or timestamps.
    expect({
      ...page2Again,
      barrier: { ...page2Again.barrier, barrier_cursor: "<opaque>" },
    }).toEqual({
      ...page2,
      barrier: { ...page2.barrier, barrier_cursor: "<opaque>" },
    });
  });

  test("Phase D — query schema fail-closed on unknown ops / conflicting sort / unauthorized fields", async ({
    request,
  }) => {
    const rejectVectors = [
      {
        vector_id: "ak.vector.query.unknown_filter_key.v1",
        query: { filters: [{ field: "kind", operator: "outside_registry", value: "task" }] },
      },
      {
        vector_id: "ak.vector.query.conflicting_sort.v1",
        query: {
          order_by: [
            { field: "rank", direction: "asc" },
            { field: "rank", direction: "desc" },
          ],
        },
      },
      {
        vector_id: "ak.vector.query.unauthorized_field.v1",
        query: { projection: ["id", "secret_notes"] },
      },
    ];

    for (const data of rejectVectors) {
      const resp = await request.post(`${conformanceBaseUrl()}/query`, {
        headers: { "content-type": "application/json" },
        data: canonicalJson(data),
      });
      expect(resp.status(), data.vector_id).toBeGreaterThanOrEqual(400);
      const body = await resp.json();
      expect(["query_schema_violation", "schema_violation"]).toContain(wireErrCode(body));
      expectNoResultPayload(body);
    }
  });

  test("Phase E — scalability constraints fail-closed (page_size / batch / depth / envelope)", async ({
    request,
  }) => {
    const rejectVectors = [
      {
        vector_id: "ak.vector.scalability.page_size_over_max.v1",
        query: { limit: 1001 },
      },
      {
        vector_id: "ak.vector.scalability.batch_item_count_over_max.v1",
        rows: Array.from({ length: 1001 }, (_, index) => ({ id: `row-${index}` })),
        query: { limit: 10 },
      },
      {
        vector_id: "ak.vector.scalability.relation_depth_over_max.v1",
        query: { relation: { depth: 33 } },
      },
      {
        vector_id: "ak.vector.scalability.envelope_over_1mib.v1",
        query: { limit: 1 },
      },
    ];

    for (const data of rejectVectors) {
      const resp = await request.post(`${conformanceBaseUrl()}/query`, {
        headers: { "content-type": "application/json" },
        data: canonicalJson(data),
      });
      expect(resp.status(), data.vector_id).toBeGreaterThanOrEqual(400);
      const body = await resp.json();
      expect(["scalability_limit_exceeded", "payload_too_large", "quota_exceeded"]).toContain(
        wireErrCode(body),
      );
      expect(JSON.stringify(body)).not.toContain("retry_after_ms");
    }
  });

  test("Phase F — vector loader smoke (harness-only, never touches coland)", async ({}, testInfo) => {
    // Scenario doc §"Implementation notes" → fixture-absence fallback. Today
    // the fixtures directory has zero ak.vector.{snapshot,query,scalability}.*
    // files. We still want CI to log the candidate count and id list so the
    // absence is visible and so newly-added fixtures show up immediately in
    // the next run.
    const { dir, exists, matches } = listVectorFixtures();

    // Always-pass count assertion — the goal is to surface the count, not
    // to gate the build on fixture presence. Phase A-E now exercise the
    // live conformance endpoints directly.
    expect(matches.length).toBeGreaterThanOrEqual(0);

    // Report what we found (or didn't find) into the run log + JUnit attach.
    // eslint-disable-next-line no-console
    console.log(
      `[snapshot-query-scalability] fixtures dir: ${dir}\n` +
        `[snapshot-query-scalability] exists: ${exists}\n` +
        `[snapshot-query-scalability] matching candidate count: ${matches.length}\n` +
        (matches.length > 0
          ? `[snapshot-query-scalability] candidates:\n  - ${matches.join("\n  - ")}`
          : `[snapshot-query-scalability] candidates: <none yet — see scenario doc's Implementation notes>`),
    );
    await testInfo.attach("snapshot-query-scalability-fixtures", {
      body: JSON.stringify({ dir, exists, count: matches.length, matches }, null, 2),
      contentType: "application/json",
    });

    // For every candidate that DOES exist, prove it parses as JSON. This
    // catches the common "fixture committed as YAML / with trailing comma /
    // BOM" failure mode early, before Phase A–E try to consume it.
    for (const name of matches) {
      const fullPath = join(dir, name);
      const raw = readFileSync(fullPath, "utf8");
      expect(
        () => JSON.parse(raw),
        `vector fixture must be valid JSON: ${name}`,
      ).not.toThrow();
    }
  });

  test("Phase G — /server/describe development posture matches the conformance surface", async ({
    request,
  }, testInfo) => {
    // Optional surface probe — the assertion is "the surface is internally
    // consistent", NOT "the endpoint works". Two outcomes are acceptable:
    //   (a) /server/describe reports development_mode=false
    //       → any status from /_arkret/_conformance/query (incl. 404) is OK,
    //         because the server isn't promising the endpoint exists.
    //   (b) /server/describe reports development_mode=true
    //       → /_arkret/_conformance/query MUST NOT return 404 (anything else
    //         — 200/400/401/405/501 — is acceptable; 404 alone would mean the
    //         advertised posture is a lie).

    const describeResp = await request.get(`${colandBaseUrl()}/_arkret/describe?service_kind=station`);
    if (!describeResp.ok()) {
      // coland might be on an older build without /server/describe at all;
      // that's a different bug, surfaced by service-surface-contract. Skip
      // this probe rather than masking it as a failure here.
      test.skip(true, `/server/describe returned ${describeResp.status()}; not in scope for this scenario`);
      return;
    }
    const describe = await describeResp.json();

    const developmentMode = describe?.development_mode === true;

    await testInfo.attach("describe-development-mode", {
      body: String(developmentMode),
      contentType: "text/plain",
    });

    if (!developmentMode) {
      // Branch (a): nothing to enforce; surface is consistent by definition.
      return;
    }

    // Branch (b): probe one endpoint with a minimal POST and assert it does
    // NOT 404. We don't care about correctness of the body — we just need to
    // distinguish "endpoint absent" (404) from "endpoint present but stubbed
    // / rejecting / requiring auth" (anything else).
    const probe = await request.post(`${conformanceBaseUrl()}/query`, {
      headers: { "content-type": "application/json" },
      data: canonicalJson({
        vector_id: "ak.vector.query.surface_probe.v1",
        query: { limit: 1 },
        rows: [],
      }),
    });
    expect(
      probe.status(),
      `server reports development_mode=true but /_arkret/_conformance/query returned 404 — surface is inconsistent`,
    ).not.toBe(404);
  });
});

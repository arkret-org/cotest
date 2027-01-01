// media-and-blob.md §§2, 2.1, 5: classification, authorized bytes and durable refusal.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { promisify } from "node:util";
import { expect, test, type Page } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { canonicalJson, createRealmApi } from "../../helpers/coland-api";
import { createDpopUserSession, openDpopUserPage, selfPathHeadersForDpopSession } from "../../helpers/users";

async function dropNativeFile(page: Page, filePath: string): Promise<void> {
  const composer = page.locator(".chat-composer .composer-input-surface");
  const zone = composer.locator(".compose-drop-zone");
  await composer.scrollIntoViewIfNeeded();
  const entry = await composer.boundingBox();
  if (!entry) throw new Error("The attachment composer has no visible bounds");
  const session = await page.context().newCDPSession(page);
  try {
    const data = { items: [], files: [filePath], dragOperationsMask: 1 };
    await session.send("Input.dispatchDragEvent", {
      type: "dragEnter", x: entry.x + entry.width / 2, y: entry.y + entry.height / 2, data,
    });
    await expect(zone).toBeVisible();
    const bounds = await zone.boundingBox();
    if (!bounds) throw new Error("The file drag did not reveal the drop target");
    for (const type of ["dragOver", "drop"] as const) {
      await session.send("Input.dispatchDragEvent", {
        type, x: bounds.x + bounds.width / 2, y: bounds.y + bounds.height / 2, data,
      });
    }
  } finally {
    await session.detach();
  }
}

async function presignProblemDiagnostic(response: import("@playwright/test").APIResponse): Promise<string> {
  if (response.status() < 400) return "";
  try {
    const problem = await response.json();
    const detail = typeof problem.detail === "string" ? problem.detail : "";
    return JSON.stringify({
      type: typeof problem.type === "string" && /^https:\/\/arkret\.org\/problems\/[a-z_]+$/.test(problem.type)
        ? problem.type : "unregistered_problem_type",
      status: typeof problem.status === "number" ? problem.status : response.status(),
      detail_kind: detail.includes("canonical JSON input is not byte-for-byte canonical")
        ? "noncanonical_json" : "other",
      detail_sha256: createHash("sha256").update(detail, "utf8").digest("hex"),
    });
  } catch {
    return "presign did not return a JSON Problem";
  }
}

test("Chat file drop freezes structured plaintext and encrypted attachments", async ({ browser, request }, testInfo) => {
  test.setTimeout(300_000);
  const flow = await openDpopUserPage(browser, request, `blob-drop-${Date.now()}`);
  if (!flow) throw new Error("Blob file-drop acceptance requires real Coauth DPoP login");
  const evidence: Array<{ realm_id: string; blob_ref: string; encryption: null | {encryption_profile: string}; size_bytes: number }> = [];
  try {
    for (const encrypted of [false, true]) {
      const realmId = await flow.page.createRealmWithDiscussion({
        title: `Blob drop ${encrypted} ${Date.now()}`,
        discoverability: "listed", joinRule: "invite", historyAccess: "since_join", mlsActivated: encrypted,
      });
      await flow.page.gotoTimelineRealm(realmId);
      const page = flow.page.page;
      const uploadRequests: import("@playwright/test").Request[] = [];
      const observe = (req: import("@playwright/test").Request) => {
        if (new URL(req.url()).pathname === "/_arkret/self/blobs/upload" && req.method() === "POST") {
          uploadRequests.push(req);
        }
      };
      page.on("request", observe);
      try {
        const body = `private attachment ${Date.now()}`;
        await expect(page.locator(".chat-input")).toBeEditable({timeout: 120_000});
        const filePath = testInfo.outputPath(`private-note-${encrypted}.txt`);
        writeFileSync(filePath, body, "utf8");
        const [response] = await Promise.all([
          page.waitForResponse(response => new URL(response.url()).pathname === "/_arkret/self/blobs/upload"
            && response.request().method() === "POST", { timeout: 90_000 }),
          dropNativeFile(page, filePath),
        ]);
        expect(response.status()).toBe(200);
        const outcome = await response.json();
        const bytes = Buffer.from(body, "utf8");
        const expectedRef = outcome.blob_ref as string;
        await expect(page.locator(".compose-upload-progress")).toContainText("1 attachment(s) ready");
        await expect(page.locator(".compose-attachment")).toHaveCount(1);
        expect(uploadRequests).toHaveLength(1);
        expect(await uploadRequests[0].headerValue("idempotency-key")).toMatch(/\S/);
        await expect(page.locator(".chat-input")).toHaveValue("");
        const base = colandBaseUrl();
        const downloadUrl = `${base}/_arkret/self/blobs/${encodeURIComponent(expectedRef)}`;
        const download = await request.get(downloadUrl, {
          headers: selfPathHeadersForDpopSession(flow.session, "GET", downloadUrl),
        });
        expect(download.status()).toBe(200);
        const stored = await download.body();
        expect(expectedRef).toBe(`ak:blob:${Buffer.concat([Buffer.from([0x01]), createHash("sha256").update(stored).digest()]).toString("base64url")}`);
        expect(download.headers()["content-type"]?.split(";", 1)[0].trim()).toBe(encrypted ? "application/octet-stream" : "text/plain");
        expect(stored.equals(bytes)).toBe(!encrypted);
        expect(stored.length).toBe(bytes.length + (encrypted ? 16 : 0));
        if (!encrypted) {
          // This Realm has not opted into direct download; plaintext also
          // requires policy authorization before a bearer URL can be issued.
          const presignUrl = `${base}/_arkret/self/blobs/presign`;
          const presigned = await request.post(presignUrl, {
            headers: { ...selfPathHeadersForDpopSession(flow.session, "POST", presignUrl), "content-type": "application/json" },
            data: canonicalJson({ blob_ref: expectedRef, scope_ref: { kind: "realm", realm_id: realmId }, purpose: "media_inline" }),
          });
          // §5.4.4.1 issuance discloses the policy denial to this authorized
          // reader. Bearer delivery hides the reason (§5.4.3, step 11).
          expect(presigned.status(), await presignProblemDiagnostic(presigned)).toBe(403);
          const problem = await presigned.json();
          expect(problem.type).toBe("https://arkret.org/problems/capability_denied");
          expect(problem.status).toBe(presigned.status());
          expect(problem.reason_code).toBe("direct_download_disallowed_presign_forbidden");
        }
        evidence.push({ realm_id: realmId, blob_ref: expectedRef, encryption: encrypted ? {encryption_profile: "ak.blob.stream_aead.v1"} : null, size_bytes: stored.length });
      } finally { page.off("request", observe); }
    }
    await testInfo.attach("blob-file-drop-classification-refs.json", {
      body: JSON.stringify({ blobs: evidence }), contentType: "application/json",
    });
  } finally { await flow.page.close(); }
});

test("Blob storage classification survives multipart, tus and a real Station restart", async ({ request }, testInfo) => {
  test.setTimeout(240_000);
  const owner = await createDpopUserSession(request, `blob-owner-${Date.now()}`);
  const outsider = await createDpopUserSession(request, `blob-outsider-${Date.now()}`);
  if (!owner || !outsider) throw new Error("Blob acceptance requires real Coauth DPoP sessions");
  const realmId = await createRealmApi(request, owner.grantJwt, {
    title: `Blob acceptance ${Date.now()}`, ownerId: owner.user.id,
  });
  const base = colandBaseUrl();
  const uploadUrl = `${base}/_arkret/self/blobs/upload`;
  const presignUrl = `${base}/_arkret/self/blobs/presign`;
  const description = await request.get(base + "/_arkret/describe?service_kind=station", { maxRedirects: 0 });
  expect(description.status()).toBe(200);
  const station = await description.json();
  expect(station.service_id).toBe(owner.accountId.station_id);
  expect(station.service_id).toBe(owner.grantAudience);
  expect(station.supported_features).toContain("ak.feature.blob.resumable_upload.tus.v1");
  expect(station.supported_operation_bundles).toContain("ak.operation_bundle.station.tus_upload.v1");
  const bindings = station.transport_bindings.filter((item: {kind: string}) => item.kind === "tus");
  expect(bindings).toHaveLength(1);
  const [binding] = bindings;
  expect(binding.extension_profile_required).toBeNull();
  expect(binding.tus_version).toContain("1.0.0");
  expect(binding.tus_extensions).toContain("creation");
  const endpoint = new URL(binding.base_url);
  expect(endpoint.protocol).toBe("https:");
  expect(endpoint.origin).toBe(new URL(base).origin);
  expect([endpoint.username, endpoint.password, endpoint.search, endpoint.hash]).toEqual(["", "", "", ""]);
  const tusUrl = endpoint.href;
  const options = await request.fetch(tusUrl, { method: "OPTIONS", maxRedirects: 0 });
  expect(options.status()).toBe(204);
  const advertised = options.headers();
  expect(advertised["tus-resumable"]).toBe("1.0.0");
  for (const [header, values] of [
    ["tus-version", binding.tus_version],
    ["tus-extension", binding.tus_extensions],
  ] as const) {
    expect(advertised[header].split(",").map(value => value.trim()).sort()).toEqual([...values].sort());
  }
  const maxSize = station.limits.resumable_upload_max_bytes ?? station.limits.blob_max_bytes;
  expect(maxSize).toBeGreaterThanOrEqual(51);
  expect(advertised["tus-max-size"]).toBe(String(maxSize));
  const whole = JSON.stringify({ encryption_profile: "ak.blob.whole_file_aead.v1" });
  const stream = JSON.stringify({ encryption_profile: "ak.blob.stream_aead.v1" });
  const headers = (method: string, url: string) => selfPathHeadersForDpopSession(owner, method, url);
  const uploadHeaders = () => ({ ...headers("POST", uploadUrl), "Idempotency-Key": randomUUID() });
  const refFor = (bytes: Buffer) => `ak:blob:${Buffer.concat([Buffer.from([0x01]), createHash("sha256").update(bytes).digest()]).toString("base64url")}`;
  const scope = canonicalJson({ kind: "realm", realm_id: realmId });
  const metadata = (encryption: string) => `encryption ${Buffer.from(encryption).toString("base64")},scope_ref ${Buffer.from(scope).toString("base64")}`;
  const getUrl = (ref: string) => `${base}/_arkret/self/blobs/${encodeURIComponent(ref)}`;
  const evidence: Array<{ blob_ref: string; encryption: unknown; size_bytes: number }> = [];
  const rejectedRefs: string[] = [];

  // Unique rejected bytes ensure an existing upload cannot hide a write.
  for (const variant of ["missing", "private_descriptor", "conflicting_mime", "ciphertext_mime"]) {
    const bytes = randomBytes(37);
    const form: Record<string, string | { name: string; mimeType: string; buffer: Buffer }> = {
      content: { name: "blob", mimeType: variant === "ciphertext_mime" ? "image/png" : "application/octet-stream", buffer: bytes },
      size_bytes: String(bytes.length), scope_ref: scope,
    };
    if (variant !== "missing") form.encryption = variant === "private_descriptor"
      ? JSON.stringify({ encryption_profile: "ak.blob.stream_aead.v1", key_ref: "private" }) : stream;
    if (variant === "conflicting_mime") form.media_type = "image/png";
    const rejected = await request.post(uploadUrl, { headers: uploadHeaders(), multipart: form });
    expect(rejected.status(), variant).toBe(422);
    const problem = await rejected.json();
    expect(problem.type, variant).toBe("https://arkret.org/problems/schema_violation");
    expect(problem.status, variant).toBe(rejected.status());
    const absentUrl = getUrl(refFor(bytes));
    rejectedRefs.push(refFor(bytes));
    expect((await request.get(absentUrl, { headers: headers("GET", absentUrl) })).status()).toBe(404);
  }

  for (const encryption of ["null", whole, stream]) {
    const bytes = Buffer.from(`classification bytes ${randomBytes(32).toString("hex")}`);
    const mediaType = encryption === "null" ? "text/plain" : "application/octet-stream";
    const response = await request.post(uploadUrl, {
      headers: uploadHeaders(), multipart: {
        content: { name: "blob", mimeType: mediaType, buffer: bytes },
        size_bytes: String(bytes.length), encryption, scope_ref: scope,
      },
    });
    expect(response.status()).toBe(200);
    const outcome = await response.json();
    expect(outcome.blob_ref).toBe(refFor(bytes));
    evidence.push({ blob_ref: outcome.blob_ref, encryption: JSON.parse(encryption), size_bytes: bytes.length });
    const url = getUrl(outcome.blob_ref);
    const download = await request.get(url, { headers: headers("GET", url) });
    expect(download.status()).toBe(200);
    expect(download.headers()["content-type"]).toBe(mediaType);
    expect(await download.body()).toEqual(bytes);
    const head = await request.head(url, { headers: headers("HEAD", url) });
    expect(head.status()).toBe(200);
    expect(Number(head.headers()["content-length"])).toBe(bytes.length);
    expect((await head.body()).length).toBe(0);
    const range = await request.get(url, { headers: { ...headers("GET", url), range: "bytes=2-7" } });
    expect(range.status()).toBe(206);
    expect(await range.body()).toEqual(bytes.subarray(2, 8));
    for (const method of ["GET", "HEAD"] as const) {
      const denied = await request.fetch(url, { method, headers: selfPathHeadersForDpopSession(outsider, method, url) });
      expect(denied.status()).toBe(404);
      expect(denied.headers()["content-range"]).toBeUndefined();
      expect((await request.fetch(url, { method })).status()).toBe(401);
    }
    if (encryption !== "null") {
      const denied = await request.post(presignUrl, {
        headers: { ...headers("POST", presignUrl), "content-type": "application/json" },
        data: canonicalJson({ blob_ref: outcome.blob_ref, scope_ref: JSON.parse(scope), purpose: "media_inline" }),
      });
      expect(denied.status(), await presignProblemDiagnostic(denied)).toBe(403);
      const problem = await denied.json();
      expect(problem.type).toBe("https://arkret.org/problems/capability_denied");
      expect(problem.status).toBe(denied.status());
    }
  }

  const tusBytes = randomBytes(51);
  const tusHeaders = (method: string, url: string) => ({
    ...headers(method, url), "tus-resumable": "1.0.0", ...(method === "POST" ? {"Idempotency-Key": randomUUID()} : {}),
  });
  for (const classification of [undefined, "{}", JSON.stringify({ encryption_profile: "unknown" })]) {
    const rejected = await request.post(tusUrl, { maxRedirects: 0, headers: {
      ...tusHeaders("POST", tusUrl), "upload-length": "51",
      ...(classification === undefined ? {} : { "upload-metadata": metadata(classification) }),
    } });
    expect(rejected.status()).toBe(422);
  }
  const creationKey = randomUUID();
  const create = (size: number) => request.post(tusUrl, { maxRedirects: 0, headers: {
    ...tusHeaders("POST", tusUrl), "Idempotency-Key": creationKey,
    "upload-length": String(size), "upload-metadata": metadata(stream),
  } });
  const [created, retry] = await Promise.all([create(tusBytes.length), create(tusBytes.length)]);
  expect(created.status()).toBe(201);
  expect(retry.status()).toBe(201);
  expect(retry.headers().location).toBe(created.headers().location);
  const conflict = await create(tusBytes.length + 1);
  expect(conflict.status()).toBe(409);
  const conflictProblem = await conflict.json();
  expect(conflictProblem.type).toBe("https://arkret.org/problems/duplicate_conflict");
  expect(conflictProblem.status).toBe(conflict.status());
  const location = new URL(created.headers().location, base).toString();
  const resource = new URL(location);
  expect(resource.origin).toBe(endpoint.origin);
  expect(resource.pathname.startsWith(endpoint.pathname + "/")).toBe(true);
  expect([resource.username, resource.password, resource.search, resource.hash]).toEqual(["", "", "", ""]);
  const patched = await request.patch(location, { maxRedirects: 0, headers: {
    ...tusHeaders("PATCH", location), "upload-offset": "0", "content-type": "application/offset+octet-stream",
  }, data: tusBytes });
  expect(patched.status()).toBe(204);
  expect(await patched.body()).toHaveLength(0);
  const receipt = patched.headers()["arkret-blob-result"];
  expect(receipt).toMatch(/^[A-Za-z0-9_-]{1,4096}$/);
  const receiptBytes = Buffer.from(receipt, "base64url");
  const outcome = JSON.parse(receiptBytes.toString("utf8"));
  expect(receiptBytes.toString("base64url")).toBe(receipt);
  expect(receiptBytes.toString("utf8")).toBe(canonicalJson(outcome));
  expect(outcome).toEqual({
    blob_ref: refFor(tusBytes), media_type: "application/octet-stream", size_bytes: tusBytes.length,
  });
  const stale = await request.patch(location, { maxRedirects: 0, headers: {
    ...tusHeaders("PATCH", location), "upload-offset": "0", "content-type": "application/offset+octet-stream",
  }, data: tusBytes });
  expect(stale.status()).toBe(409);
  expect(stale.headers()["arkret-blob-result"]).toBeUndefined();
  const override = await request.patch(location, { maxRedirects: 0, headers: {
    ...tusHeaders("PATCH", location), "upload-offset": String(tusBytes.length),
    "content-type": "application/offset+octet-stream", "upload-metadata": metadata("null"),
  } });
  expect(override.status()).toBe(422);
  const unchangedOffset = await request.head(location, { maxRedirects: 0, headers: tusHeaders("HEAD", location) });
  expect(unchangedOffset.status()).toBe(200);
  expect(unchangedOffset.headers()["upload-offset"]).toBe(String(tusBytes.length));
  expect(unchangedOffset.headers()["arkret-blob-result"]).toBe(receipt);
  evidence.push({ blob_ref: refFor(tusBytes), encryption: JSON.parse(stream), size_bytes: tusBytes.length });

  const topologyPath = process.env.COTEST_TOPOLOGY_PATH;
  if (!topologyPath) throw new Error("Blob durability requires runner-owned Station restart control");
  const topology = JSON.parse(readFileSync(topologyPath, "utf8")) as {
    servers: Array<{ name: string; coland: { control?: { script_path: string; state_path: string } } }>;
  };
  const control = topology.servers.find(server => server.name === "server1")?.coland.control;
  if (!control) throw new Error("server1 restart control is unavailable");
  await promisify(execFile)("pwsh", ["-NoProfile", "-File", control.script_path,
    "-TopologyPath", topologyPath, "-ServerName", "server1", "-Action", "restart"],
  { timeout: 60_000, windowsHide: true });
  expect(JSON.parse(readFileSync(control.state_path, "utf8")).restarted).toBe(true);
  await expect.poll(async () => {
    try {
      const current = await request.get(base + "/_arkret/describe?service_kind=station", { timeout: 5_000, maxRedirects: 0 });
      if (!current.ok()) return false;
      const refreshed = await current.json();
      return refreshed.service_id === owner.accountId.station_id
        && refreshed.supported_operation_bundles.includes("ak.operation_bundle.station.tus_upload.v1")
        && refreshed.transport_bindings.some((item: { kind: string; base_url: string }) =>
          item.kind === "tus" && item.base_url === binding.base_url);
    } catch { return false; }
  }, { timeout: 60_000 }).toBe(true);
  const recoveredAfterRestart = await request.head(location, { maxRedirects: 0, headers: tusHeaders("HEAD", location) });
  expect(recoveredAfterRestart.status()).toBe(200);
  expect(recoveredAfterRestart.headers()["upload-offset"]).toBe(String(tusBytes.length));
  expect(recoveredAfterRestart.headers()["arkret-blob-result"]).toBe(receipt);
  for (const row of evidence) {
    const url = getUrl(row.blob_ref);
    const restored = await request.get(url, { headers: headers("GET", url) });
    expect(restored.status()).toBe(200);
    expect(refFor(await restored.body())).toBe(row.blob_ref);
    if (row.encryption !== null) {
      const denied = await request.post(presignUrl, {
        headers: { ...headers("POST", presignUrl), "content-type": "application/json" },
        data: canonicalJson({ blob_ref: row.blob_ref, scope_ref: JSON.parse(scope), purpose: "media_inline" }),
      });
      expect(denied.status(), await presignProblemDiagnostic(denied)).toBe(403);
      const problem = await denied.json();
      expect(problem.type).toBe("https://arkret.org/problems/capability_denied");
      expect(problem.status).toBe(denied.status());
      const changed = await request.post(uploadUrl, { headers: uploadHeaders(), multipart: {
        content: { name: "blob", mimeType: "application/octet-stream", buffer: await restored.body() },
        size_bytes: String(row.size_bytes), scope_ref: scope, encryption: "null",
      } });
      expect(changed.status()).toBe(409);
      const changedProblem = await changed.json();
      expect(changedProblem.type).toBe("https://arkret.org/problems/failed_precondition");
      expect(changedProblem.status).toBe(changed.status());
    }
  }
  await testInfo.attach("blob-classification-durable-refs.json", {
    body: JSON.stringify({ realm_id: realmId, blobs: evidence, rejected_refs: rejectedRefs }), contentType: "application/json",
  });
});

import { eventIsInRealm } from "../../helpers/event-ingress";
// Real product attachment selection, durable preparation, upload, send and receive.
import { createHash } from "node:crypto";
import { publicScreenshot } from "../../helpers/screenshots";
import { execFile } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import { expect, test, type Page } from "../../helpers/arkret-test";
import { canonicalJson, createDiscussionStrandApi } from "../../helpers/coland-api";
import { acceptPrivateRealmInvitation } from "../../helpers/private-realm-invitation";
import { observeMessageSendAction } from "../../helpers/action-evidence";
import { colandBaseUrl } from "../../helpers/env";
import { grantInviteConsentArkret } from "../../helpers/contact-api";
import { readScopeMlsGroupCurrentApi } from "../../helpers/coland-api/mls";
import { uint64Decimal, uint64Value } from "../../helpers/uint64-decimal";
import { createDpopUserSession, issueInviteLocatorToken, openDpopUserPageFromSession, selfPathHeadersForDpopSession, type JointUserPage } from "../../helpers/users";

const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

async function keyPackageStateNames(page: Page): Promise<string[]> {
  return page.evaluate(async () => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open("inkson.secret.inkson", 1);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    try {
      return await new Promise<string[]>((resolve, reject) => {
        const request = db.transaction("entries", "readonly").objectStore("entries").getAllKeys();
        request.onsuccess = () => resolve(request.result.map(String)
          .filter(name => name.startsWith("inkson.mls_key_package.identity_state.v1.")));
        request.onerror = () => reject(request.error);
      });
    } finally { db.close(); }
  });
}

async function inspectStoredBlobs(refs: string[]) {
  const controls = process.env.COTEST_READONLY_DATABASE_CONTROLS;
  if (!controls) throw new Error("attachment acceptance requires the managed Station database lease");
  const lease = JSON.parse(readFileSync(join(controls, "server1.json"), "utf8"));
  expect(new URL(lease.public_url).origin).toBe(new URL(colandBaseUrl()).origin);
  const connection = new URL(lease.database_url);
  for (const ref of refs) expect(ref).toMatch(/^ak:blob:[A-Za-z0-9_-]{44}$/);
  const query = `BEGIN READ ONLY; SELECT COALESCE(json_agg(json_build_object('id',id,'media_type',media_type,'filename',filename,'size_bytes',size_bytes,'payload',payload)), '[]'::json) FROM public.blobs WHERE id IN (${refs.map(ref => "'" + ref + "'").join(",")}); ROLLBACK;`;
  const {stdout} = await promisify(execFile)("psql", ["-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", query], {
    windowsHide: true, timeout: 30_000, env: {...process.env,
      PGHOST: connection.hostname, PGPORT: connection.port || "5432", PGUSER: decodeURIComponent(connection.username),
      PGPASSWORD: decodeURIComponent(connection.password), PGDATABASE: decodeURIComponent(connection.pathname.slice(1))},
  });
  return JSON.parse(stdout.trim()) as Array<{id: string;media_type: string;filename: string|null;size_bytes: number;payload: any}>;
}

async function holderAttachments(page: Page) {
  return page.evaluate(async () => {
    const result = <T>(request: IDBRequest<T>): Promise<T> => new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error);
    });
    const db = await result(indexedDB.open("inkson.secret.inkson", 1));
    try {
      const tx = db.transaction(["entries", "wrapping_keys"], "readonly");
      const [key, names, entries] = await Promise.all([
        result(tx.objectStore("wrapping_keys").get("primary")) as Promise<CryptoKey>,
        result(tx.objectStore("entries").getAllKeys()), result(tx.objectStore("entries").getAll()),
      ]);
      if (!key || key.extractable) throw new Error("attachment vault needs its non-extractable wrapping key");
      const objects: Record<string, any>[] = [];
      for (let i = 0; i < names.length; ++i) {
        if (!String(names[i]).startsWith("inkson.outbound.v1::") || !String(names[i]).endsWith(".standard")) continue;
        const entry = entries[i] as {iv: Uint8Array; ct: Uint8Array};
        const bytes = await crypto.subtle.decrypt({name: "AES-GCM", iv: Uint8Array.from(entry.iv).buffer}, key, Uint8Array.from(entry.ct).buffer);
        const root = JSON.parse(new TextDecoder().decode(bytes));
        let state = root;
        if (Array.isArray(root.pages)) {
          const index = names.indexOf(`${names[i]}.metadata`);
          if (index < 0) throw new Error("committed attachment metadata missing");
          const metadata = entries[index] as {iv: Uint8Array; ct: Uint8Array};
          const packed = await crypto.subtle.decrypt({name: "AES-GCM", iv: Uint8Array.from(metadata.iv).buffer},
            key, Uint8Array.from(metadata.ct).buffer);
          state = JSON.parse(new TextDecoder().decode(packed));
        }
        const canonical = (value: any): string => {
          if (value === null || typeof value !== "object") return JSON.stringify(value);
          if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
          return "{" + Object.keys(value).sort().map(name => JSON.stringify(name) + ":" + canonical(value[name])).join(",") + "}";
        };
        for (const object of state.attachments ?? []) {
          const identityBytes = new TextEncoder().encode(canonical([object.authority,object.device_id,object.id]));
          const identity = "sha256:" + Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",identityBytes)), byte => byte.toString(16).padStart(2,"0")).join("");
          const ciphertext: number[] = [];
          for (let part = 0; part < (object.prepared?.part_count ?? 0); ++part) {
            const entryName = `inkson.current.v1/attachment_objects/${identity}/ciphertext/${part.toString(16).padStart(8,"0")}`;
            const position = names.findIndex(name => String(name) === entryName);
            if (position < 0) throw new Error("prepared attachment lost its ciphertext part");
            const wrapped = entries[position] as {iv: Uint8Array;ct: Uint8Array};
            const packed = await crypto.subtle.decrypt({name:"AES-GCM",iv:Uint8Array.from(wrapped.iv).buffer,additionalData:new TextEncoder().encode(entryName)},key,Uint8Array.from(wrapped.ct).buffer);
            const encoded = new TextDecoder().decode(packed);
            const base64 = String(encoded).replace(/-/g,"+").replace(/_/g,"/");
            for (const char of atob(base64 + "=".repeat((4-base64.length%4)%4))) ciphertext.push(char.charCodeAt(0));
          }
          objects.push({id: object.id, salt: object.salt, scope: object.scope, strand: object.strand_id, uploaded: object.uploaded,
            submitted: object.submitted_operation, filename: object.filename, inputLength: object.input?.length ?? 0,
            descriptor: object.prepared?.descriptor, ciphertext, blobRef: object.prepared?.blob_ref});
        }

      }
      return objects;
    } finally { db.close(); }
  });
}

async function drop(page: Page, filePath: string) {
  const composer = page.locator(".chat-composer .composer-input-surface");
  const zone = composer.locator(".compose-drop-zone");
  await expect(zone).toBeEnabled({timeout: 120_000});
  await composer.scrollIntoViewIfNeeded();
  const entry = await composer.boundingBox();
  if (!entry) throw new Error("The attachment composer has no visible bounds");
  await page.evaluate(({x, y}) => {
    const zone = document.querySelector(".compose-drop-zone");
    const initialHit = Boolean(zone?.contains(document.elementFromPoint(x, y)));
    const events: Array<{type: string; trusted: boolean; inside_zone: boolean; files: number}> = [];
    const receive = (event: Event) => {
      if (events.length >= 12) return;
      events.push({type: event.type, trusted: event.isTrusted,
        inside_zone: event.target instanceof Node && Boolean(zone?.contains(event.target)),
        files: event instanceof DragEvent ? event.dataTransfer?.files.length ?? 0 : 0});
    };
    for (const kind of ["dragenter", "dragover", "drop"]) document.addEventListener(kind, receive, true);
    (window as any).__cotestAttachmentDrop = () => {
      for (const kind of ["dragenter", "dragover", "drop"]) document.removeEventListener(kind, receive, true);
      delete (window as any).__cotestAttachmentDrop;
      return {events, initial_hit_inside_zone: initialHit};
    };
  }, {x: entry.x + entry.width / 2, y: entry.y + entry.height / 2});
  const session = await page.context().newCDPSession(page);
  try {
    const data = {items: [], files: [filePath], dragOperationsMask: 1};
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
    const trace = await page.evaluate(() => (window as any).__cotestAttachmentDrop?.()).catch(() => ({unavailable: true}));
    const path = test.info().outputPath(`attachment-drop-${Date.now()}.json`);
    writeFileSync(path, JSON.stringify(trace, null, 2));
    await test.info().attach("attachment-drop", {path, contentType: "application/json"});
  }
}

async function scrollTimeline(page: Page, edge: "oldest" | "latest") {
  await page.bringToFront();
  await page.locator(".message-list").evaluate((feed, last) => {
    feed.scrollTop = last ? feed.scrollHeight : 0;
    feed.dispatchEvent(new Event("scroll", {bubbles: true}));
  }, edge === "latest");
}

// Sync applies timeline rows in batches. Keep the target in view through
// layout changes without clicking the manual load control or reloading.
async function showTimelineImage(
  page: Page, expected: "verified" | "tampered", edge: "oldest" | "latest" = "oldest",
) {
  const image = page.getByRole("img", {name: "private-image.png", exact: true});
  const load = page.getByRole("button", {name: "Load image: private-image.png", exact: true});
  const failure = page.locator(".attachment-verification-failed").first();
  await expect.poll(async () => {
    if (await image.isVisible()) return "verified";
    if (await failure.isVisible()) return "tampered";
    await scrollTimeline(page, edge);
    await load.evaluateAll(buttons => buttons[0]?.scrollIntoView({block: "center"}));
    return "loading";
  }, {timeout: 120_000, intervals: [250, 500, 1000]}).toBe(expected);
}

function recordBlobRanges(page: Page, reference: string) {
  // Keep the assertion's synchronous capture and request order unchanged.
  // Retain only numeric range coordinates and outcome classes on failure.
  const requests: import("@playwright/test").Request[] = [];
  const safeRange = (value: string | null | undefined) =>
    !value ? "missing" : /^bytes=\d{1,12}-\d{1,12}$/.test(value) ? value : "invalid";
  const ranges: string[] = [];
  page.on("request", request => {
    const url = new URL(request.url());
    if (decodeURIComponent(url.pathname) === `/_arkret/self/blobs/${reference}`) {
      requests.push(request);
      ranges.push(request.headers()["range"] ?? "missing");
    }
  });
  const failureEvidence = async () => {
    const observations = await Promise.all(requests.map(async (request, index) => {
      const method = request.method();
      const response = request.existingResponse();
      const header = response ? await request.headerValue("range").catch(() => null) : null;
      const returned = response?.headers()["content-range"];
      return {
        index,
        method: ["GET", "HEAD", "OPTIONS"].includes(method) ? method : "other",
        observed: safeRange(ranges[index]),
        sent: safeRange(header),
        status: response?.status() ?? null,
        returned: !returned ? "missing" :
          /^bytes \d{1,12}-\d{1,12}\/\d{1,12}$/.test(returned) ? returned : "invalid",
        failed: request.failure() !== null,
      };
    }));
    const path = test.info().outputPath("attachment-range-observations.json");
    writeFileSync(path, JSON.stringify(observations));
    await test.info().attach("attachment-range-observations", {path, contentType: "application/json"});
  };
  return {ranges, failureEvidence};
}

// Keep failure evidence free of message bodies, attachment names and credentials.
function trackAttachmentRead(page: Page) {
  const outcomes: Record<string, number> = {};
  const note = (key: string) => { outcomes[key] = (outcomes[key] ?? 0) + 1; };
  page.on("pageerror", () => note("script_error"));
  page.on("response", response => {
    const [, protocol, scope, collection] = new URL(response.url()).pathname.split("/");
    if (protocol === "_arkret" && scope === "self" &&
        ["committed-events", "blobs", "account", "events"].includes(collection)) {
      note(collection + "/" + response.status());
    }
  });
  return async () => {
    const state = await page.evaluate(() => {
      const feed = document.querySelector(".message-list");
      return {
        feed: feed && [feed.scrollTop, feed.scrollHeight, feed.clientHeight],
        rows: document.querySelectorAll(".msg-body").length,
        classes: [...new Set(Array.from(document.querySelectorAll(".msg-body *, [class*=attachment], .chat-status, .message-send-status"))
          .flatMap(element => Array.from(element.classList))
          .filter(value => /^(attachment|verified|message|msg|encrypted|decryption|content)-[a-z-]+$/.test(value)))].sort(),
      };
    }).catch(() => null);
    await test.info().attach("attachment-read-state", {body: JSON.stringify({outcomes, state}), contentType: "application/json"});
  };
}

async function verifyDemandAndRemount(page: Page, filename: string, plain: Buffer, ciphertextSize: number, receivedRanges: string[], retry?: ReturnType<Page["locator"]>) {
  await page.bringToFront();
  const largeLink = page.getByRole("button", {name: filename, exact: true});
  await expect(retry ?? largeLink).toBeVisible({timeout: 120_000});
  // Scroll the virtualized row into place before starting a user demand.
  // Resizing the preceding long-text reader can move it out of the window.
  await (retry ?? largeLink).evaluate(node => node.scrollIntoView({block: "center", behavior: "instant"}));
  await page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(retry ?? largeLink).toBeInViewport({timeout: 30_000});
  expect(receivedRanges, "mounting a file must not start a body read").toEqual([]);
  const [download] = await Promise.all([
    page.waitForEvent("download", {timeout: 120_000}),
    (retry ?? largeLink).click(),
    expect(page.locator(".verified-attachment-download").and(largeLink),
      "retry must complete verification before saving").toBeVisible({timeout: 110_000})
  ]).catch(async error => {
    const state = await page.locator(".attachment-failure, .attachment-progress, .verified-attachment-download, .attachment-retry").evaluateAll(elements =>
      elements.map(element => ({classes: element.className, visible: element.getClientRects().length > 0}))).catch(() => []);
    await test.info().attach("attachment-verification-state", {body: JSON.stringify({state, receivedRanges}), contentType: "application/json"});
    const diagnostic = await page.evaluate(() => ({
      open: document.querySelectorAll(".attachment-open").length,
      retry: document.querySelectorAll(".attachment-retry").length,
      loading: document.querySelectorAll(".attachment-loading").length,
      verified: document.querySelectorAll(".verified-attachment-download").length,
      errors: Array.from(document.querySelectorAll(".attachment-failure *")).flatMap(n =>
        Array.from(n.classList).filter(c => /^attachment-[a-z-]+$/.test(c))),
    })).catch(() => null);
    throw new Error(`File verification failed ${JSON.stringify({diagnostic, ranges: receivedRanges.length})}`, {cause: error});
  });
  const largeDownloadPath = await download.path();
  if (!largeDownloadPath) throw new Error("The verified attachment download has no local artifact");
  const downloaded = readFileSync(largeDownloadPath);
  expect(sha(downloaded)).toBe(sha(plain));
  const cipherSegmentBytes = 262_144 + 16;
  const expectedRanges = [];
  for (let start = 0; start < ciphertextSize; start += 4 * cipherSegmentBytes) {
    expectedRanges.push(`bytes=${start}-${Math.min(ciphertextSize, start + 4 * cipherSegmentBytes) - 1}`);
  }
  expect(receivedRanges).toEqual(expectedRanges);
  // Traverse the live router. A document reload intentionally creates a cold cache.
  const receiverDocument = await page.evaluate(() => performance.timeOrigin);
  await page.locator(".rail-brand:visible").click();
  await expect(page).toHaveURL(url => url.pathname === "/");
  await expect(largeLink).toHaveCount(0);
  await page.goBack();
  await expect(largeLink).toBeVisible({timeout: 120_000});
  expect(await page.evaluate(() => performance.timeOrigin)).toBe(receiverDocument);
  const [repeatDownload] = await Promise.all([
    page.waitForEvent("download", {timeout: 120_000}),
    largeLink.click(),
  ]).catch(async cause => {
    const classes = await page.locator("[class*=attachment]").evaluateAll(nodes =>
      [...new Set(nodes.flatMap(n => Array.from(n.classList).filter(c => /^(verified-)?attachment-[a-z-]+$/.test(c))))]);
    throw new Error(`Remounted file did not download ${JSON.stringify({classes, ranges: receivedRanges.length})}`, {cause});
  });
  const repeatPath = await repeatDownload.path();
  if (!repeatPath) throw new Error("The remounted attachment download has no local artifact");
  expect(sha(readFileSync(repeatPath))).toBe(sha(plain));
  expect(receivedRanges).toEqual(expectedRanges);
}

test("encrypted attachment demand on reopening a committed file @fully-implemented", async ({browser, request}, testInfo) => {
  test.setTimeout(480_000);
  const session = await createDpopUserSession(request, "attachment-reader");
  if (!session) throw new Error("attachment reader requires a live account");
  const reader = (await openDpopUserPageFromSession(browser, session))?.page;
  if (!reader) throw new Error("attachment reader did not open");
  try {
    await reader.completeRecoveryKeySetupIfPrompted();
    await reader.acknowledgeRecommendedEncryptionPromptIfVisible();
    await reader.completeMlsAccountRecoveryIfPrompted(session.recoveryKey!);
    const marker = `attachment readback ${Date.now()}`;
    const realm = await reader.createRealm({title: marker, discoverability: "listed", joinRule: "invite", historyAccess: "since_join", mlsActivated: true});
    await reader.completeMlsAccountRecoveryIfPrompted(session.recoveryKey!);
    // Exercise the ordinary encrypted composer on this device before the
    // attachment-only checks. The first chat visit also drives local recovery.
    await reader.gotoTimelineRealm(realm);
    await reader.completeMlsAccountRecoveryIfPrompted(session.recoveryKey!);
    await reader.sendTimelineMessage(realm, "Preparing encrypted file transfer");
    // Realm creation and MLS Genesis are separate commits. A local group
    // cannot authorize the upload until its Genesis is on the accepted cut.
    await expect.poll(() => readScopeMlsGroupCurrentApi(request, session.grantJwt, realm),
      {timeout: 120_000, intervals: [500, 1_000, 2_000]}).toBeDefined();
    // The accepted snapshot and local MLS state must both be ready before
    // file selection. A blocked selection has no frozen upload to retry.
    await reader.page.locator(".chat-input").fill(marker);
    await expect(reader.page.locator(".send-chat-button")).toBeEnabled({timeout: 120_000});
    const filename = "demand-readback.bin";
    const bytes = Buffer.alloc(3 * 1024 * 1024 + 11, 0xa5);
    const file = testInfo.outputPath(filename);
    writeFileSync(file, bytes);
    const upload = reader.page.waitForResponse(response => new URL(response.url()).pathname === "/_arkret/self/blobs/upload" && response.status() === 200, {timeout: 90_000});
    await reader.page.locator(".attachment-menu-button").click();
    const chooser = reader.page.waitForEvent("filechooser");
    await reader.page.locator("button.attachment-file-picker").click();
    await (await chooser).setFiles(file);
    const stored = await (await upload.catch(async (cause) => {
      const progress = (await reader.page.locator(".compose-upload-progress").allTextContents()).join(" ").toLowerCase();
      const markers = ["failed", "unavailable", "error", "upload", "encrypt", "save", "persist", "storage",
        "blob", "http", "quota", "index", "secure", "device", "commit", "target", "changed", "policy", "genesis",
        "digest", "key", "ciphertext", "missing", "invalid", "unsupported", "prepare", "frozen", "retry", "permission",
        "session", "scope", "mls", "pending", "format", "browser", "local", "exceed", "size", "metadata", "network"];
      throw new Error(`Attachment upload stalled: ${markers.filter(m => progress.includes(m)).join(",")}`, {cause});
    })).json();
    const encryptedSize = bytes.length + Math.ceil(bytes.length / 262_144) * 16;
    expect(Number(stored.size_bytes)).toBe(encryptedSize);
    const {ranges, failureEvidence} = recordBlobRanges(reader.page, stored.blob_ref);
    const submission = reader.page.waitForRequest(req => {
      if (req.method() !== "POST" || new URL(req.url()).pathname !== "/_arkret/self/events") return false;
      const body = req.postDataJSON();
      const event = body.event ?? body.submission?.event;
      return event?.kind === "ak.message.create" && eventIsInRealm(event, realm)
        && event.payload.blob_refs?.includes(stored.blob_ref);
    }, {timeout: 90_000});
    await reader.sendTimelineMessage(realm, marker);
    const body = (await submission).postDataJSON();
    const original = (body.event ?? body.submission.event).event_id;
    expect(typeof original).toBe("string");
    // Reopen the committed source with an empty receiver cache.
    await reader.gotoTimelineRealm(realm);
    // Withhold only this committed source. Its rendered descriptor cannot
    // authorize a blob read. Restore access and retry in the same document.
    const demand = reader.page.getByRole("button", {name: filename, exact: true});
    await expect(demand).toBeVisible({timeout: 120_000});
    const target = (url: URL) => decodeURIComponent(url.pathname) === `/_arkret/self/committed-events/${original}`;
    let withheld = 0;
    await reader.page.route(target, async route => {
      if (route.request().method() !== "GET") return route.fallback();
      withheld++;
      await route.fulfill({status: 404, contentType: "application/problem+json", json: {
        type: "https://arkret.org/problems/not_found", title: "Not found", status: 404,
        detail: "Original unavailable",
      }});
    });
    const evidence = trackAttachmentRead(reader.page);
    await demand.click();
    await expect(reader.page.locator(".attachment-original-unavailable")).toHaveText(
      "Could not verify the original message for this attachment.", {timeout: 60_000});
    expect(withheld).toBeGreaterThan(0);
    expect(ranges).toEqual([]);
    await reader.page.unroute(target);
    await verifyDemandAndRemount(reader.page, filename, bytes, encryptedSize, ranges,
      reader.page.locator("button.attachment-retry")).catch(async error => {
        await failureEvidence();
        await evidence();
        throw error;
      });
    await testInfo.attach("attachment-readback-ranges", {body: JSON.stringify({size: bytes.length, encryptedSize, ranges, sha256: sha(bytes)}), contentType: "application/json"});
  } finally {
    await reader.close();
  }
});

test("encrypted attachment two-device upload/send/history/render and exact restart recovery @fully-implemented @community-collaboration-gate", async ({browser, request}, testInfo) => {
  test.setTimeout(1_800_000);
  const [aliceSession, bobSession] = await Promise.all([
    createDpopUserSession(request, "attachment-alice"), createDpopUserSession(request, "attachment-bob"),
  ]);
  if (!aliceSession || !bobSession) throw new Error("attachment acceptance requires the real joint Coauth deployment");
  const alice = (await openDpopUserPageFromSession(browser, aliceSession))?.page;
  if (!alice) throw new Error("sender device did not open");
  let bob: JointUserPage | undefined;
  let late: JointUserPage | undefined;
  let lostKeyPackageResponse = false;
  let keyPackageFailureObserved = false;
  let advertisedPrivateStateNames: string[] = [];
  let acceptedKeyPackageRefs: string[] = [];
  const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=", "base64");
  const marker = `private attachment two-device ${Date.now()}`;
  const uploads: Array<{ref: string; size: number; digest: string; metadata: Record<string, string>}> = [];
  let cut = true;
  try {
    await alice.completeRecoveryKeySetupIfPrompted();
    await alice.acknowledgeRecommendedEncryptionPromptIfVisible();
    await alice.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);
    const realm = await alice.createRealm({title: marker, discoverability: "listed", joinRule: "invite", historyAccess: "since_join", mlsActivated: true});
    await alice.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);
    await grantInviteConsentArkret(request, bobSession.grantJwt, bobSession.user, aliceSession.user.id);
    const locator = await issueInviteLocatorToken(request, bobSession.grantJwt);
    await alice.inviteFromAdmin(realm, bobSession.user.id, bobSession.user.id, {token: locator});
    bob = (await openDpopUserPageFromSession(browser, bobSession, {
      beforeNavigate: async page => {
        page.on("console", message => {
          if (lostKeyPackageResponse && message.text().includes("MLS KeyPackage publish bootstrap failed")) {
            keyPackageFailureObserved = true;
          }
        });
        await page.route(/\/_arkret\/self\/keys\/keypackages\/upload$/, async route => {
          const response = await route.fetch();
          if (lostKeyPackageResponse || response.status() !== 200) {
            await route.fulfill({ response });
            return;
          }
          const outcome = await response.json();
          expect(outcome.accepted_count).toBeGreaterThan(0);
          acceptedKeyPackageRefs = outcome.keypackage_refs;
          advertisedPrivateStateNames = await keyPackageStateNames(page);
          expect(advertisedPrivateStateNames.length).toBeGreaterThanOrEqual(outcome.accepted_count);
          lostKeyPackageResponse = true;
          // The Station has already accepted this batch. Its error response
          // must not cause the recipient to discard any advertised init key.
          await route.fulfill({ response, status: 503, json: {
            type: "https://arkret.org/problems/temporarily_unavailable",
            title: "Temporarily unavailable", status: 503,
            detail: "Accepted KeyPackage upload response lost",
          } });
        });
      },
    }))?.page;
    if (!bob) throw new Error("receiver device did not open");
    await bob.completeRecoveryKeySetupIfPrompted();
    await bob.acknowledgeRecommendedEncryptionPromptIfVisible();
    await bob.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);
    await expect.poll(() => lostKeyPackageResponse && keyPackageFailureObserved,
      {timeout: 120_000}).toBe(true);
    const assertAdvertisedKeysRetained = async () => {
      const names = new Set(await keyPackageStateNames(bob!.page));
      expect(advertisedPrivateStateNames.every(name => names.has(name)),
        "an uncertain upload must retain all previously durable advertised private states").toBe(true);
    };
    await assertAdvertisedKeysRetained();
    await bob.page.reload({waitUntil: "domcontentloaded"});
    await bob.gotoHome();
    await assertAdvertisedKeysRetained();
    await bob.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);
    await acceptPrivateRealmInvitation(alice, bob, realm);
    await alice.gotoTimelineRealm(realm);
    await expect.poll(async () => {
      const current = await readScopeMlsGroupCurrentApi(request, aliceSession.grantJwt, realm);
      return current === undefined ? -1n : uint64Value(current.epoch);
    },
      {timeout: 120_000, intervals: [1_000, 2_000]}).toBeGreaterThanOrEqual(1n);
    await bob.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);
    await Promise.all([alice.gotoTimelineRealm(realm), bob.gotoTimelineRealm(realm)]);

    // Lose the first accepted upload response. The restarted sender must reuse
    // the exact already accepted object rather than encrypt another nonce.
    const uploadPattern = /\/_arkret\/self\/blobs\/upload(?:\?.*)?$/;
    await alice.page.route(uploadPattern, async route => {
      const response = await route.fetch();
      expect(response.status()).toBe(200);
      const outcome = await response.json();
      const objects = await holderAttachments(alice.page);
      const object = objects.find(o => o.blobRef === outcome.blob_ref);
      expect(object?.descriptor?.encryption_profile).toBe("ak.blob.stream_aead.v1");
      expect(object?.descriptor?.content_key_salt).toBe(object?.salt);
      const ciphertext = Buffer.from(object!.ciphertext);
      const digest = createHash("sha256").update(ciphertext).digest();
      const token = Buffer.concat([Buffer.from([0x01]), digest]).toString("base64url");
      expect(outcome.blob_ref).toBe("ak:blob:" + token);
      expect(ciphertext.equals(png)).toBe(false);
      const body = route.request().postDataBuffer()!.toString("latin1");
      expect(body).not.toContain("private-image.png");
      expect(body).not.toContain("image/png");
      expect(body).not.toContain(object!.salt);
      expect(body).toContain("application/octet-stream");
      expect(body).toContain('{"encryption_profile":"ak.blob.stream_aead.v1"}');
      uploads.push({ref: outcome.blob_ref, size: outcome.size_bytes, digest: sha(ciphertext), metadata: {encryption_profile: "ak.blob.stream_aead.v1"}});
      if (cut) { cut = false; await route.abort("failed"); } else { await route.fulfill({response}); }
    });
    // Exercise the actual file chooser in an encrypted composer (Inkson #39).
    // Later uploads retain the drop path and all existing ciphertext/restart
    // assertions; opening the menu alone cannot count as upload coverage.
    const imagePath = testInfo.outputPath("private-image.png");
    writeFileSync(imagePath, png);
    await alice.page.locator(".attachment-menu-button").click();
    const fileChooser = alice.page.waitForEvent("filechooser");
    await alice.page.locator("button.attachment-file-picker").click();
    await (await fileChooser).setFiles(imagePath);
    await expect.poll(async () => uploads.length, {timeout: 60_000}).toBe(1);
    const before = (await holderAttachments(alice.page)).find(o => o.scope.realm_id === realm)!;
    expect(before.inputLength).toBe(0);
    expect(before.uploaded).toBe(false);
    await alice.page.reload({waitUntil: "domcontentloaded"});
    await alice.completeRecoveryKeySetupIfPrompted();
    await alice.gotoTimelineRealm(realm);
    try {
      await expect(alice.page.locator(".compose-attachment")).toHaveCount(1, {timeout: 120_000});
      await expect.poll(async () => (await holderAttachments(alice.page)).find(o => o.id === before.id)?.uploaded,
        {timeout: 120_000}).toBe(true);
    } catch (error) {
      await testInfo.attach("attachment-recovery-targets.json", {contentType: "application/json", body: JSON.stringify({
        frozen: {id:before.id,scope:before.scope,strand:before.strand,blob_ref:before.blobRef},
        objects: (await holderAttachments(alice.page)).map(o => ({id:o.id,scope:o.scope,strand:o.strand,uploaded:o.uploaded})),
        source: await alice.page.locator(".composer-send-scope").allTextContents(),
        progress: await alice.page.locator(".compose-upload-progress").allTextContents(),
        chips: await alice.page.locator(".compose-attachment").count(),
        uploads: uploads.map(u=>u.ref),
      })});
      throw error;
    }
    const resumed = (await holderAttachments(alice.page)).find(o => o.id === before.id)!;
    expect(resumed.descriptor).toEqual(before.descriptor);
    expect(resumed.ciphertext).toEqual(before.ciphertext);
    expect(resumed.uploaded).toBe(true);
    expect(uploads.length).toBeGreaterThanOrEqual(2);
    expect(new Set(uploads.map(u => u.ref)).size).toBe(1);
    await alice.page.unroute(uploadPattern);

    let create: Record<string, any> | undefined;
    alice.page.on("request", req => {
      if (req.method() !== "POST" || new URL(req.url()).pathname !== "/_arkret/self/events") return;
      const body = req.postDataJSON();
      const event = body.event ?? body.submission?.event;
      if (event?.kind === "ak.message.create" && eventIsInRealm(event, realm)) create = event;
    });
    const receiverState = trackAttachmentRead(bob.page);
    await alice.sendTimelineMessage(realm, marker);
    await expect.poll(() => create?.payload?.blob_refs ?? [], {timeout: 60_000}).toContain(before.blobRef);
    expect(create!.payload.content).toBeUndefined();
    expect(JSON.stringify(create)).not.toContain("private-image.png");
    expect(JSON.stringify(create)).not.toContain(marker);
    const originalMessageId = create!.event_id as string;
    await showTimelineImage(bob.page, "verified", "latest").catch(async error => {
      await receiverState();
      throw error;
    });
    const verifyImage = async () => {
      const image = bob!.page.getByRole("img", {name: "private-image.png", exact: true});
      const bytes = await image.evaluate(async (img: HTMLImageElement) => Array.from(new Uint8Array(await (await fetch(img.src)).arrayBuffer())));
      expect(Buffer.from(bytes)).toEqual(png);
      await expect.poll(() => image.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBe(1);
    };
    await verifyImage();

    // Switching conversations away and back cancels the old continuation.
    // The server accepted its bytes, but no stale result may mark it ready.
    const alternateStrand = await createDiscussionStrandApi(request, aliceSession.grantJwt, realm, aliceSession.user.id, {
      authorityRootController: aliceSession.user.id,
    });
    expect(alternateStrand).not.toBe(before.strand);
    const chatRoute = (strand: string) => `/chat/${encodeURIComponent(realm)}/${encodeURIComponent(strand)}`;
    const sentImage = alice.page.getByRole("img", {name: "private-image.png", exact: true});
    await expect(sentImage).toBeVisible();
    let abaAccepted = false;
    let abaDiscarded = false;
    const observeAbaDiscard = (message: import("@playwright/test").ConsoleMessage) => {
      if (message.text().includes("stale attachment upload continuation discarded")) abaDiscarded = true;
    };
    alice.page.on("console", observeAbaDiscard);
    let releaseAba!: () => void;
    const abaHeld = new Promise<void>(resolve => { releaseAba = resolve; });
    await alice.page.route(uploadPattern, async route => {
      const response = await route.fetch();
      expect(response.status()).toBe(200);
      abaAccepted = true;
      await abaHeld;
      await route.fulfill({response}).catch(() => {});
    });
    const targetAbaPath = testInfo.outputPath("target-aba.png");
    writeFileSync(targetAbaPath, png);
    await drop(alice.page, targetAbaPath);
    await expect.poll(() => abaAccepted, {timeout: 60_000}).toBe(true);
    await alice.navigateWithinApp(chatRoute(alternateStrand));
    await expect(alice.page.locator(".chat-panel.initial-sync-complete")).toBeVisible();
    await expect(sentImage).toHaveCount(0);
    await alice.navigateWithinApp(chatRoute(before.strand));
    await expect(sentImage).toBeVisible();
    releaseAba();
    await expect.poll(() => abaDiscarded, {timeout: 30_000}).toBe(true);
    alice.page.off("console", observeAbaDiscard);
    await alice.page.unroute(uploadPattern);
    const aba = (await holderAttachments(alice.page)).find(o => o.filename === "target-aba.png")!;
    expect(aba.uploaded).toBe(false);
    await expect(alice.page.locator(".send-chat-button")).toBeDisabled();
    await alice.page.getByRole("button", {name: "Retry uploads", exact: true}).click();
    await expect.poll(async () => (await holderAttachments(alice.page)).find(o => o.id === aba.id)?.uploaded,
      {timeout: 120_000}).toBe(true);
    expect((await holderAttachments(alice.page)).find(o => o.id === aba.id)?.descriptor).toEqual(aba.descriptor);
    await alice.sendTimelineMessage(realm, `${marker} target cancellation recovered`);
    await expect(bob.page.getByRole("img", {name: "target-aba.png", exact: true})).toBeVisible({timeout: 120_000});

    // New objects use fresh salt/key material even for identical source bytes.
    const freshImagePath = testInfo.outputPath("fresh-private-image.png");
    writeFileSync(freshImagePath, png);
    await drop(alice.page, freshImagePath);
    await expect.poll(async () => (await holderAttachments(alice.page)).find(o => o.filename === "fresh-private-image.png")?.uploaded,
      {timeout: 120_000}).toBe(true);
    const fresh = (await holderAttachments(alice.page)).find(o => o.filename === "fresh-private-image.png")!;
    expect(fresh.salt).not.toBe(before.salt);
    expect(fresh.blobRef).not.toBe(before.blobRef);
    expect(fresh.ciphertext).not.toEqual(before.ciphertext);
    const large = Buffer.alloc(3 * 1024 * 1024 + 11);
    for (let i = 0; i < large.length; ++i) large[i] = (i * 17 + 9) % 251;
    await alice.page.evaluate(({name, size}) => {
      const original = Blob.prototype.arrayBuffer;
      const originalSlice = Blob.prototype.slice;
      const slices = new WeakSet<Blob>();
      const belongs = (blob: Blob) => slices.has(blob)
        || (blob instanceof File && blob.name === name && blob.size === size);
      (window as any).__attachmentSourceReads = {sizes: [] as number[], original, originalSlice};
      Blob.prototype.slice = function(this: Blob, ...args: Parameters<Blob["slice"]>) {
        const slice = originalSlice.apply(this, args);
        if (belongs(this)) slices.add(slice);
        return slice;
      };
      Blob.prototype.arrayBuffer = function(this: Blob) {
        if (belongs(this)) (window as any).__attachmentSourceReads.sizes.push(this.size);
        return original.call(this);
      };
    }, {name: "large-private.bin", size: large.length});
    const largePath = testInfo.outputPath("large-private.bin");
    writeFileSync(largePath, large);
    await drop(alice.page, largePath);
    await expect.poll(async () => (await holderAttachments(alice.page)).find(o => o.filename === "large-private.bin")?.uploaded,
      {timeout: 120_000}).toBe(true);
    const sourceReads = await alice.page.evaluate(() => {
      const trace = (window as any).__attachmentSourceReads;
      Blob.prototype.arrayBuffer = trace.original;
      Blob.prototype.slice = trace.originalSlice;
      return trace.sizes as number[];
    });
    expect(sourceReads.reduce((sum, size) => sum + size, 0)).toBe(large.length);
    // Native File leases subdivide each crypto segment into bounded 64 KiB pulls.
    const nativeReadBytes = 65_536;
    expect(Math.max(...sourceReads)).toBeLessThanOrEqual(nativeReadBytes);
    expect(sourceReads.length).toBe(Math.ceil(large.length / nativeReadBytes));
    const largeObject = (await holderAttachments(alice.page)).find(o => o.filename === "large-private.bin")!;
    expect(largeObject.descriptor).toMatchObject({
      encryption_profile: "ak.blob.stream_aead.v1", segment_bytes: 262_144, size_bytes: large.length,
    });
    const {ranges: receivedRanges, failureEvidence} = recordBlobRanges(bob.page, largeObject.blobRef);
    const segmentedBody = `${marker} fresh and segmented`;
    await alice.page.getByRole("textbox", {name: "Message", exact: true}).fill(segmentedBody);
    await expect(alice.page.locator(".send-chat-button")).toBeEnabled({timeout: 120_000});
    const segmentedRow = alice.page.locator(".chat-message").filter({hasText: segmentedBody}).first();
    const finishSendAction = await observeMessageSendAction(alice.page);
    try {
      await alice.page.locator(".send-chat-button").click();
      await expect.poll(async () => {
        if (!await segmentedRow.count()) return "not-started";
        const error = segmentedRow.locator(".chat-message-error");
        if (await error.count()) return `failed: ${(await error.allTextContents()).join(" ")}`;
        return /(?:^|\s)is-canonical-message(?:\s|$)/.test(await segmentedRow.getAttribute("class") ?? "")
          ? "accepted" : "pending";
      }, {timeout: 120_000, message: "the multi-attachment message must be accepted before sender reload"}).toBe("accepted");
    } finally {
      await finishSendAction(testInfo, {
        message_row_present: await segmentedRow.count() > 0,
        draft_retained: await alice.page.getByRole("textbox", {name: "Message", exact: true}).inputValue() === segmentedBody,
      });
    }
    await expect(bob.page.getByRole("img", {name: "fresh-private-image.png", exact: true})).toBeVisible({timeout: 120_000});
    await verifyDemandAndRemount(bob.page, "large-private.bin", large, largeObject.ciphertext.length, receivedRanges)
      .catch(async error => {
        await failureEvidence();
        throw error;
      });

    const longBody = `${marker} long text\n` + "segmented UTF-8 正文\n".repeat(20_000) + "long-text-final-验收";
    const longInput = alice.page.getByRole("textbox", { name: "Message", exact: true });
    try {
      await expect(longInput).toBeVisible({timeout: 120_000});
      await expect(longInput).toBeEditable({timeout: 120_000});
      // Enter one large paste through the production input handler. The full
      // receiver byte comparison below checks that the entire draft is consumed.
      await longInput.evaluate((input: HTMLTextAreaElement, text) => {
        const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
        setter.call(input, text);
        input.dispatchEvent(new InputEvent("input", {bubbles: true, inputType: "insertFromPaste", data: text}));
      }, longBody);
      await expect(longInput).toHaveValue(longBody);
    } catch (error) {
      await testInfo.attach("long-text-input-boundary.json", {contentType: "application/json", body: JSON.stringify({
        path: new URL(alice.page.url()).pathname,
        input: await longInput.evaluate((input: HTMLTextAreaElement) => ({length: input.value.length,
          disabled: input.disabled, readOnly: input.readOnly, rectangle: input.getBoundingClientRect().toJSON(),
          display: getComputedStyle(input).display, visibility: getComputedStyle(input).visibility})),
      })});
      await testInfo.attach("long-text-input-boundary.png", {contentType: "image/png", body: await publicScreenshot(alice.page)});
      throw error;
    }
    await expect(alice.page.locator(".send-chat-button")).toBeEnabled({timeout: 120_000});
    await alice.page.locator(".send-chat-button").click();
    // Open the durable row, after reconciliation replaces the optimistic send.
    // A reader owned by the queued row is retired with that row's identity.
    for (const page of [alice.page, bob.page]) {
      const fullText = page.getByRole("button", {name: "Read full text", exact: true});
      const accepted = page.locator(".chat-message").filter({has: fullText});
      await expect(accepted).toHaveCount(1, {timeout: 120_000});
      await expect(accepted).toHaveClass(/\bis-canonical-message\b/, {timeout: 120_000});
    }
    for (const page of [alice.page, bob.page]) {
      await page.bringToFront();
      // Re-resolve the canonical row while foreground reconciliation replaces DOM nodes.
      const open = page.locator(".chat-message.is-canonical-message")
        .getByRole("button", {name: "Read full text", exact: true});
      await open.click({trial: true});
      await expect(open).toBeInViewport();
      await open.click();
      await expect(page.locator(".verified-long-text-viewport")).toContainText(`${marker} long text`, {timeout: 120_000});
    }
    const textReader = bob.page.locator(".verified-long-text");
    const firstReaderNode = await textReader.elementHandle();
    if (!firstReaderNode) throw new Error("The verified long-text reader has no mounted element");
    const textLink = textReader.locator("button.verified-attachment-download");
    const firstDownloadPromise = bob.page.waitForEvent("download");
    await textLink.click();
    const firstDownload = await firstDownloadPromise;
    const firstPageUrl = firstDownload.url();
    expect(firstPageUrl).toMatch(/^blob:/);
    const firstReaderId = await textReader.evaluate((element: HTMLElement) => {
      const identities = new WeakMap<Element, number>();
      let next = 0;
      const token = (node: Element) => {
        let value = identities.get(node);
        if (value === undefined) { value = ++next; identities.set(node, value); }
        return value;
      };
      (window as any).__attachmentReaderTrace = {changes: [], token, observer: null};
      return token(element);
    });
    const firstBinding = await textReader.evaluate((element: HTMLElement) => ({
      rowClass: element.closest(".chat-message")?.className ?? null,
      readerClass: element.className,
      feed: element.closest('[id^="chat-feed-"]')?.id ?? null,
    }));
    await textReader.evaluate((element: HTMLElement) => {
      const feed = element.closest('[id^="chat-feed-"]')!;
      const trace = (window as any).__attachmentReaderTrace;
      const changes: unknown[] = trace.changes;
      const ids = (node: Node) => node instanceof Element ? [node, ...Array.from(node.querySelectorAll('.chat-message,.verified-long-text,.verified-long-text-viewport'))]
        .filter(e => e.matches(".chat-message,.verified-long-text,.verified-long-text-viewport"))
        .map(e => ({node: trace.token(e), className: e.className})) : [];
      const observer = new MutationObserver(entries => {
        for (const entry of entries) {
          const removed = Array.from(entry.removedNodes).flatMap(ids);
          const added = Array.from(entry.addedNodes).flatMap(ids);
          if ((removed.length || added.length) && changes.length < 200) changes.push({time: performance.now(), removed, added});
        }
      });
      observer.observe(feed, {childList: true, subtree: true});
      trace.observer = observer;
    });
    const textViewport = bob.page.locator(".verified-long-text-viewport");
    const firstPageHeight = await textViewport.evaluate((element: HTMLElement) => element.getBoundingClientRect().height);
    expect(firstPageHeight).toBeGreaterThan(0);
    expect(firstPageHeight).toBeLessThanOrEqual(384);
    let fullText: string;
    try {
      await bob.page.locator(".verified-long-text-last").click();
      await expect(bob.page.locator(".verified-long-text-viewport")).toContainText("long-text-final-验收");
      // Let ResizeObserver/virtual-window feedback settle; paging must keep the
      // same mounted verified artifact, rather than recreating a revoked URL.
      await bob.page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
      await expect(bob.page.locator(".verified-long-text-viewport")).toContainText("long-text-final-验收");
      await expect.poll(() => textReader.evaluate((element, original) => element === original, firstReaderNode)).toBe(true);
      const nextDownloadPromise = bob.page.waitForEvent("download");
      await textLink.click();
      const nextDownload = await nextDownloadPromise;
      expect(nextDownload.url()).toBe(firstPageUrl);
      expect(await textViewport.evaluate((element: HTMLElement) => element.getBoundingClientRect().height)).toBe(firstPageHeight);
      const fullTextPath = await nextDownload.path();
      if (!fullTextPath) throw new Error("The verified long-text download has no local artifact");
      fullText = readFileSync(fullTextPath, "utf8");
    } catch (error) {
      await testInfo.attach("long-text-reader-boundary.json", {contentType: "application/json", body: JSON.stringify({
        firstPageUrl, firstReaderId, firstPageHeight, firstBinding,
        current: await textReader.evaluate((element: HTMLElement) => ({
          reader: (window as any).__attachmentReaderTrace?.token(element) ?? null,
          readerClass: element.className,
          rowClass: element.closest(".chat-message")?.className ?? null,
          rectangle: element.getBoundingClientRect().toJSON(),
          lastDisabled: (element.querySelector("button.verified-long-text-last") as HTMLButtonElement)?.disabled,
          feed: element.closest('[id^="chat-feed-"]')?.scrollTop,
        })).catch(() => null),
        changes: await bob.page.evaluate(() => (window as any).__attachmentReaderTrace?.changes),
      })});
      throw error;
    } finally {
      await bob.page.evaluate(() => { (window as any).__attachmentReaderTrace?.observer.disconnect(); delete (window as any).__attachmentReaderTrace; });
    }
    expect(fullText).toBe(longBody);
    const preparedBlobs = (await holderAttachments(alice.page)).filter(o => o.scope.realm_id === realm && o.uploaded);
    const storedBlobs = await inspectStoredBlobs(preparedBlobs.map(o => o.blobRef));
    expect(storedBlobs).toHaveLength(preparedBlobs.length);
    for (const stored of storedBlobs) {
      expect(stored.payload).toEqual({
        scope_ref: {kind: "realm", realm_id: realm},
        encryption: {encryption_profile: "ak.blob.stream_aead.v1"},
      });
      expect(stored.media_type).toBe("application/octet-stream");
      expect(stored.filename).toBeNull();
      expect(stored.size_bytes).toBe(preparedBlobs.find(o => o.blobRef === stored.id)!.ciphertext.length);
    }

    // A genuine Add advances the accepted epoch. Existing members retain old
    // authorized checkpoints, while a since-join member has no historical key.
    const oldEpoch = uint64Decimal((await readScopeMlsGroupCurrentApi(request, aliceSession.grantJwt, realm))!.epoch);
    const lateSession = await createDpopUserSession(request, "attachment-late-history");
    if (!lateSession) throw new Error("historical authorization needs a real third participant");
    await grantInviteConsentArkret(request, lateSession.grantJwt, lateSession.user, aliceSession.user.id);
    const lateLocator = await issueInviteLocatorToken(request, lateSession.grantJwt);
    await alice.inviteFromAdmin(realm, lateSession.user.id, lateSession.user.id, {token: lateLocator});
    late = (await openDpopUserPageFromSession(browser, lateSession))?.page;
    if (!late) throw new Error("late-history device did not open");
    await late.completeRecoveryKeySetupIfPrompted();
    await late.acknowledgeRecommendedEncryptionPromptIfVisible();
    await late.completeMlsAccountRecoveryIfPrompted(lateSession.recoveryKey!);
    await acceptPrivateRealmInvitation(alice, late, realm);
    await alice.gotoTimelineRealm(realm);
    await expect.poll(async () => {
      const current = await readScopeMlsGroupCurrentApi(request, aliceSession.grantJwt, realm);
      return current === undefined ? -1n : uint64Value(current.epoch);
    },
      {timeout: 120_000}).toBeGreaterThan(uint64Value(oldEpoch));
    await late.gotoTimelineRealm(realm);
    const historicalSourceUrl = `${colandBaseUrl()}/_arkret/self/committed-events/${encodeURIComponent(originalMessageId)}`;
    const historicalSource = await request.get(historicalSourceUrl, {
      headers: selfPathHeadersForDpopSession(lateSession, "GET", historicalSourceUrl),
    });
    expect(historicalSource.status()).toBe(404);
    expect((await historicalSource.json()).type).toBe("https://arkret.org/problems/not_found");
    await expect(late.page.locator(".verified-attachment-image")).toHaveCount(0);
    await expect(late.page.locator(".verified-long-text")).toHaveCount(0);
    await bob.page.reload({waitUntil: "domcontentloaded"});
    await bob.gotoTimelineRealm(realm);
    await showTimelineImage(bob.page, "verified");
    await verifyImage();
    const previousPreviewUrl = await bob.page.getByRole("img", {name: "private-image.png", exact: true}).getAttribute("src");
    expect(previousPreviewUrl).toMatch(/^blob:/);
    await bob.gotoHome();
    expect(await bob.page.evaluate(async url => {
      try { await fetch(url!); return true; } catch { return false; }
    }, previousPreviewUrl)).toBe(false);
    await expect(bob.page.locator(".verified-attachment-image")).toHaveCount(0);
    await bob.gotoTimelineRealm(realm);
    await showTimelineImage(bob.page, "verified");
    await scrollTimeline(bob.page, "latest");
    await bob.page.getByRole("button", {name: "Read full text", exact: true}).click();
    await expect(bob.page.locator(".verified-long-text-viewport")).toContainText(`${marker} long text`, {timeout: 120_000});
    await bob.page.reload({waitUntil: "domcontentloaded"});
    await bob.gotoTimelineRealm(realm);
    await showTimelineImage(bob.page, "verified");
    await verifyImage();

    const base = colandBaseUrl();
    const presignUrl = `${base}/_arkret/self/blobs/presign`;
    const denied = await request.post(presignUrl, {headers: {...selfPathHeadersForDpopSession(aliceSession, "POST", presignUrl), "content-type": "application/json"},
      data: canonicalJson({blob_ref: before.blobRef, scope_ref: { kind: "realm", realm_id: realm }, purpose: "media_inline"})});
    expect(denied.status()).toBe(403);
    expect((await denied.json()).type).toBe("https://arkret.org/problems/capability_denied");

    // A corrupt authenticated HTTP response must not create a usable preview.
    let tampered = 0;
    await bob.page.route(/\/_arkret\/self\/blobs\/[^/?]+(?:\?.*)?$/, async route => {
      if (decodeURIComponent(new URL(route.request().url()).pathname) !== `/_arkret/self/blobs/${before.blobRef}`) { await route.continue(); return; }
      const response = await route.fetch();
      const bytes = await response.body(); bytes[0] ^= 1; tampered += 1;
      await route.fulfill({response, body: bytes});
    });
    await bob.page.reload({waitUntil: "domcontentloaded"});
    await bob.gotoTimelineRealm(realm);
    await showTimelineImage(bob.page, "tampered");
    await expect(bob.page.locator(".attachment-verification-failed").first()).toHaveText(
      "Could not load and verify this attachment.", {timeout: 120_000});
    expect(tampered).toBeGreaterThan(0);
    await scrollTimeline(bob.page, "latest");
    await bob.page.getByRole("button", {name: "Read full text", exact: true}).click();
    await expect(bob.page.locator(".verified-long-text-viewport")).toContainText(
      `${marker} long text`, {timeout: 120_000});
    await expect(bob.page.getByRole("img", {name: "private-image.png", exact: true})).toHaveCount(0);
    await testInfo.attach("encrypted-attachment-two-device-evidence.json", {body: JSON.stringify({realm, senderDevice: aliceSession.user.deviceId, receiverDevice: bobSession.user.deviceId,
      blobs: preparedBlobs.map(o => ({blob_ref: o.blobRef, encryption: {encryption_profile: "ak.blob.stream_aead.v1"}, size_bytes: o.ciphertext.length})),
      postgres_rows: storedBlobs, uploads, original_descriptor: before.descriptor,
      assertions: {exact_restart_object: true, private_structured_send: true, receiver_bytes_and_pixels: true, receiver_restart: true,
        accepted_keypackage_response_lost: lostKeyPackageResponse, advertised_private_states_survive_failure_and_reload: advertisedPrivateStateNames.length,
        accepted_keypackage_refs: acceptedKeyPackageRefs,
        target_draft_aba_cancel_and_exact_recovery: true, fresh_object_salt_and_ciphertext: true,
        bounded_browser_source_reads: sourceReads, received_ranges_after_remount: receivedRanges, large_segmented_file_sha256: sha(large), long_text_full_sha256: sha(Buffer.from(fullText)),
        long_text_paging_keeps_artifact_url: true, long_text_viewport_height: firstPageHeight,
        historical_epoch_advanced_from: oldEpoch, since_join_historical_source_not_found: true, since_join_no_historical_preview: true,
        preview_url_revoked_on_target_navigation: true,
        ciphertext_presign_refused: true, tamper_no_preview: tampered}}), contentType: "application/json"});
  } catch (error) {
    for (const [label, reader] of [["alice", alice], ["bob", bob], ["late", late]] as const) {
      if (!reader) continue;
      const path = testInfo.outputPath(`attachment-failure-state-${label}.json`);
      writeFileSync(path, JSON.stringify(await reader.page.evaluate(() => ({
        readers: Array.from(document.querySelectorAll(".attachment-open,.attachment-progress,.attachment-failure,.verified-attachment,.verified-long-text-viewport")).map(node => node.className),
        attachments: document.querySelectorAll(".compose-attachment").length,
        draft_nonempty: Boolean((document.querySelector(".chat-input") as HTMLTextAreaElement | null)?.value),
        send_disabled: (document.querySelector(".send-chat-button") as HTMLButtonElement | null)?.disabled ?? true,
        status: Array.from(document.querySelectorAll(".chat-status,.compose-upload-progress,.composer-send-diagnostic,.chat-message-error,.message-send-status"))
          .map(node => (node.textContent ?? "").slice(0, 500)).slice(0, 20),
      })).catch(() => ({unavailable: true})), null, 2));
      await testInfo.attach(`attachment-failure-state-${label}`, {path, contentType: "application/json"});
    }
    throw error;
  } finally { await late?.close(); await bob?.close(); await alice.close(); }
});

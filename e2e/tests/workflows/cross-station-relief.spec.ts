import { createFirstDiscussionFromSetup } from "../../helpers/first-discussion";
import { matchesRealmChatRoute } from "../../helpers/navigation";
import { observeSnapshotPages } from "../../helpers/snapshot-pages";
import { acceptPrivateRealmInviteLink } from "../../helpers/private-realm-invitation";
// Contract: e2e/scenarios/workflows/cross-station-relief.md
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { expect, test, type Page, type Browser, type APIRequestContext, type TestInfo } from "../../helpers/arkret-test";
import { accountActorId, assertAuthoritySubmitOutcome, canonicalJson, sdkEventDerivedObjectId, wireErrCode } from "../../helpers/coland-api";
import { eventIsInRealm, decodeIngressEvents, type IngressEvent } from "../../helpers/event-ingress";
import { colandServiceId, configuredServerCount, type ColandKey } from "../../helpers/env";
import { prepareBrowserNetworkOutage } from "../../helpers/browser-network-outage";
import { openRegisteredUserPage } from "../../helpers/users";
import { snapshotAdmissionCut, coveredAfter, type AdmissionCut } from "../../helpers/mls-admission-cut";
import { expectComposerReadyBeforeDisconnect, submitOrdinaryComposerDraft } from "../../helpers/composer-handoff";
import { revealTimelineEvent } from "../../helpers/timeline-visibility";
import { publicMlsRuntimeDiagnostic } from "../../helpers/mls-runtime-diagnostics";
import { readOrdinaryHistoryDiagnostic } from "../../helpers/ordinary-history-diagnostics";
import type { EventAdmissionSubmission } from "../../helpers/generated/spec-wire-objects";

const invitationAcceptKind: EventAdmissionSubmission["event"]["kind"] = "ak.realm_invite_link.accept";
const problemVocabulary = JSON.parse(readFileSync(new URL(
  "../../../../arkret/spec/v1/artifacts/registry/error-code-registry.json", import.meta.url,
), "utf8")) as { codes: Array<{ code: string }>; reason_codes: Array<{ code: string }> };
const registeredProblems = new Set(problemVocabulary.codes.map(value => value.code));
const registeredReasons = new Set(problemVocabulary.reason_codes.map(value => value.code));

test.use({ trace: "off", video: "off", screenshot: "off" });

type Flow = Awaited<ReturnType<typeof openRegisteredUserPage>> & { server: ColandKey };
type Cut = AdmissionCut & { members: Set<string> };


async function admitted(page: Page, kind: string, realm: string, action: () => Promise<unknown>) {
  let signedDigest: string | undefined;
  const pending = page.waitForResponse(async response => {
    const request = response.request();
    if (request.method() !== "POST" || new URL(response.url()).pathname !== "/_arkret/self/events") return false;
    const event = decodeIngressEvents(request.postData()).find(event => event.kind === kind && eventIsInRealm(event, realm));
    if (!event) return false;
    const digest = createHash("sha256").update(canonicalJson(event)).digest("hex");
    signedDigest ??= digest;
    expect(digest, "a retry must keep the original signed Event").toBe(signedDigest);
    if (response.status() !== 503) return true;
    // Observe the product's own exact replay. A transient response is
    // neither acceptance nor permission to reissue the UI command.
    const problem = await response.json();
    return wireErrCode(problem) !== "temporarily_unavailable" || problem.recovery_class !== "retry_exact_backoff";
  }, { timeout: 240_000 });
  const [response] = await Promise.all([pending, action()]);
  const outcome = await response.json();
  expect(response.status(), `${kind} refusal=${wireErrCode(outcome) || "none"}`).toBe(200);
  expect(outcome.status).toBe("committed");
  const event = decodeIngressEvents(response.request().postData()).find(event => event.kind === kind && eventIsInRealm(event, realm))!;
  assertAuthoritySubmitOutcome(outcome, event, `cross-station relief ${kind}`);
  return event;
}

async function delivered(author: Flow, readers: Flow[], realm: string, strandId: string, text: string, observed?: (event: string) => void) {
  const event = await admitted(author.page.page, "ak.message.create", realm, () => author.page.sendTimelineMessage(realm, text));
  expect(event.payload?.strand_id).toBe(strandId);
  observed?.(String(event.event_id));
  expect(JSON.stringify(event).includes(text), "project content stays encrypted on ingress").toBe(false);
  for (const reader of readers) await expect(reader.page.page.locator(".chat-message").filter({ hasText: text }), `${reader.server} decrypts the accepted report exactly once`).toHaveCount(1, { timeout: 120_000 });
  return event;
}

async function grantWriting(manager: Flow, member: Flow, realm: string): Promise<string> {
  const page = manager.page.page;
  await manager.page.openRealmPermissionEditor(realm);
  await page.locator(".cap-grant-tag-input input").fill("ak.message.create");
  await page.locator(".cap-grant-subject-input input").fill(canonicalJson({ principal_id: member.user.id, station_id: colandServiceId(member.server) }));
  const event = await admitted(page, "ak.capability.grant", realm, () => page.locator(".cap-grant-submit-button").click());
  expect(event.payload?.grant).toMatchObject({ subject: accountActorId(member.user.id, member.server), actions: ["ak.message.create"] });
  await expect(page.locator(".realm-settings-content > .write-status")).toContainText("Permission granted. Grant ID:", { timeout: 120_000 });
  return sdkEventDerivedObjectId(event);
}

async function runReliefProject(admission: "concurrent" | "late-welcome", browser: Browser, request: APIRequestContext, testInfo: TestInfo) {
  test.setTimeout(1_800_000);
  expect(configuredServerCount(), "this project requires three independently configured Stations").toBeGreaterThanOrEqual(3);
  expect(new Set(["server1", "server2", "server3"].map(server => colandServiceId(server as ColandKey))).size).toBe(3);
  const stamp = Date.now();
  const flows: Flow[] = [];
  const phases: Array<{ phase: string; completed_at: string }> = [];
  const cuts = new Map<string, Cut>();
  const reportRefs = new Set<string>();
  const joinIntents = new Map<ColandKey, Set<string>>();
  const fetchedReports = new Map<ColandKey, Set<string>>();
  const reads = new Map<ColandKey, Map<string, number>>();
  const observedDelivery = async (author: Flow, readers: Flow[], target: string, strandId: string, text: string) => delivered(author, readers, target, strandId, text, event => reportRefs.add(event));
  const bobMessages: Array<{ event_id: string; digest: string }> = [];
  const failures: Array<{ server: ColandKey; method: string; path: string; status: number; code?: string }> = [];
  const transports = new Map<ColandKey, Awaited<ReturnType<typeof prepareBrowserNetworkOutage>>>();
  const runtimeDiagnostics = new Map<ColandKey, Map<string, { sample: ReturnType<typeof publicMlsRuntimeDiagnostic>; count: number }>>();
  let outage: Awaited<ReturnType<typeof prepareBrowserNetworkOutage>> | undefined;
  let releaseHeld: ((forward: boolean) => void) | undefined;
  let realm: string | undefined;
  let auditRealm: string | undefined;
  let twoMemberCut: Cut | undefined;
  let previousBasis: AdmissionCut | undefined;
  const checkpoint = (phase: string) => {
    phases.push({ phase, completed_at: new Date().toISOString() });
    writeFileSync(testInfo.outputPath("relief-progress.json"), JSON.stringify({ realm, audit_realm: auditRealm, admission, phases }, null, 2));
  };
  checkpoint("project started");
  try {
    for (const [index, role] of ["coordinator", "logistics", "auditor"].entries()) {
      const server = `server${index + 1}` as ColandKey;
      const flow = await openRegisteredUserPage(browser, request, `relief-${role}`, {
        server,
        beforeNavigate: async page => {
          const observations = new Map<string, { sample: ReturnType<typeof publicMlsRuntimeDiagnostic>; count: number }>();
          runtimeDiagnostics.set(server, observations);
          page.on("console", message => {
            const sample = publicMlsRuntimeDiagnostic(message.text());
            if (!sample) return;
            const key = JSON.stringify(sample);
            const previous = observations.get(key);
            if (previous) previous.count++;
            else if (observations.size < 64) observations.set(key, { sample, count: 1 });
          });
          const invitationIntents = new Set<string>();
          joinIntents.set(server, invitationIntents);
          page.on("request", request => {
            if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return;
            for (const event of decodeIngressEvents(request.postData())) {
              if (event.kind === invitationAcceptKind && eventIsInRealm(event, realm)) invitationIntents.add(String(event.event_id));
            }
          });
          const transport = await prepareBrowserNetworkOutage(page);
          transports.set(server, transport);
          if (index === 1) outage = transport;
          const fetched = new Set<string>();
          fetchedReports.set(server, fetched);
          const completedReads = new Map<string, number>();
          reads.set(server, completedReads);
          const observeSnapshot = observeSnapshotPages();
          page.on("response", async response => {
            const path = new URL(response.url()).pathname;
            if (path.startsWith("/_arkret/") && response.status() >= 400) failures.push({ server, method: response.request().method(), path, status: response.status(), code: wireErrCode(await response.json().catch(() => undefined)) });
            if (path.startsWith("/_arkret/self/") && response.status() === 200) {
              const key = `${response.request().method()} ${path}`;
              completedReads.set(key, (completedReads.get(key) ?? 0) + 1);
              if (path === "/_arkret/self/streams/scan" || path === "/_arkret/self/account/subscribe" ||
                  path.startsWith("/_arkret/self/committed-events/")) {
                const visit = (value: unknown, depth: number) => {
                  if (depth > 10 || !value || typeof value !== "object") return;
                  const row = value as Record<string, unknown>;
                  if (row.kind === "ak.message.create" && typeof row.event_id === "string" && /^ak:event:[A-Za-z0-9_-]{44}$/.test(row.event_id)) fetched.add(row.event_id);
                  for (const child of Object.values(row)) visit(child, depth + 1);
                };
                if (path.endsWith("/subscribe")) {
                  const text = await response.text().catch(() => "");
                  for (const line of text.split(/\r?\n/)) {
                    if (!line.trim()) continue;
                    try { visit(JSON.parse(line), 0); }
                    catch { failures.push({ server, method: response.request().method(), path, status: response.status(), code: "invalid_ndjson" }); }
                  }
                } else {
                  visit(await response.json().catch(() => undefined), 0);
                }
              }
            }
            if (index !== 0) return;
            const cut = await observeSnapshot(response);
            if (!cut) return;
            const { entries, realm: target } = cut;
            const mls = entries.find(entry => entry.selector?.kind === "mls_group" && entry.selector.scope_ref?.kind === "realm" && entry.selector.scope_ref.realm_id === target);
            if (target && mls) cuts.set(target, {
              members: new Set(entries.filter(entry => entry.selector?.kind === "member_state" && entry.value?.membership === "join").map(entry => canonicalJson(entry.selector.actor_id))),
              ...snapshotAdmissionCut(mls.selector, mls.value, target),
            });
          });
          if (index === 1) page.on("request", request => {
            if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return;
            for (const event of decodeIngressEvents(request.postData())) if (event.kind === "ak.message.create") bobMessages.push({ event_id: String(event.event_id), digest: createHash("sha256").update(canonicalJson(event)).digest("hex") });
          });
        },
      });
      flows.push({ ...flow, server });
    }
    const [alice, bob, carol] = flows;
    checkpoint("three browser-owned identities registered at three distinct Stations");
    realm = await alice.page.createRealm({ title: `Relief supply operation ${stamp}`, summary: "Coordination, logistics and audit collaborate across three independent Stations.", joinRule: "invite", mlsActivated: true });
    const strandId = await createFirstDiscussionFromSetup(alice.page.page, realm, "Relief coordination");
    await alice.page.gotoRealmAdminSection(realm, "access");
    const panel = alice.page.page.locator(".realm-invite-links");
    await panel.getByLabel("Maximum different accounts", { exact: true }).fill("2");
    await panel.getByRole("button", { name: "Prepare invitation", exact: true }).click();
    await expect(panel.locator(".realm-invite-link-message")).toContainText("prepared locally");
    await panel.getByRole("button", { name: "Publish / retry same invitation", exact: true }).click();
    const shared = panel.locator("textarea.realm-invite-link-share");
    await expect(shared).toBeVisible({ timeout: 90_000 });
    await expect.poll(async () => (await shared.inputValue()).includes("lt=invite"), { timeout: 90_000 }).toBe(true);
    const link = await shared.inputValue();
    for (const member of [bob, carol]) {
      const basis = cuts.get(realm)!;
      const { event_id } = await acceptPrivateRealmInviteLink(alice.page, member.page, realm, link, strandId);
      if (previousBasis) expect(basis.genesis).toBe(previousBasis.genesis);
      if (twoMemberCut) expect(BigInt(basis.epoch)).toBeGreaterThanOrEqual(BigInt(twoMemberCut.epoch));
      previousBasis = basis;
      expect([...joinIntents.get(member.server)!], "synchronization retries keep the exact accepted invitation Event").toEqual([event_id]);
      writeFileSync(testInfo.outputPath(`relief-history-join-${member.server}.json`), JSON.stringify(await readOrdinaryHistoryDiagnostic(member.page.page, realm), null, 2));
      if (admission === "late-welcome" && member === bob) {
        await outage!.disconnect();
        await alice.page.gotoTimelineRealm(realm, { strandId });
        await expect.poll(() => {
          const cut = cuts.get(realm!);
          return !!cut && coveredAfter(cut, basis) && cut.members.size === 2
            && [alice, bob].every(flow => cut.members.has(canonicalJson(accountActorId(flow.user.id, flow.server))));
        }, { timeout: 180_000 }).toBe(true);
        twoMemberCut = cuts.get(realm)!;
        checkpoint("logistics disconnects after joining while the coordinator covers the two-member MLS group");
      }
    }
    checkpoint("two remote members join through their own Stations using the limited invitation");
    const bobGrant = await grantWriting(alice, bob, realm);
    await grantWriting(alice, carol, realm);
    for (const flow of admission === "concurrent" ? flows : [alice, carol]) await flow.page.gotoTimelineRealm(realm, { strandId });
    await expect.poll(() => {
      const cut = cuts.get(realm!);
      return !!cut && coveredAfter(cut, previousBasis!)
        && (admission === "concurrent" || coveredAfter(cut, twoMemberCut!))
        && flows.every(flow => cut.members.has(canonicalJson(accountActorId(flow.user.id, flow.server))));
    }, { timeout: 180_000 }).toBe(true);
    const initialCut = cuts.get(realm)!;
    if (admission === "late-welcome") {
      await outage!.reconnect();
      await bob.page.gotoTimelineRealm(realm, { strandId });
    }
    for (const flow of flows) writeFileSync(testInfo.outputPath(`relief-history-before-report-${flow.server}.json`), JSON.stringify(await readOrdinaryHistoryDiagnostic(flow.page.page, realm), null, 2));
    const kickoff = `Relief approved: 120 water packs, three trucks and an audited delivery window. ${stamp}`;
    const kickoffEvent = await observedDelivery(alice, flows, realm, strandId, kickoff);
    await expect.poll(() => transports.get("server3")!.hasReceivedEvent(String(kickoffEvent.event_id)), { timeout: 120_000,
      message: "the departed-Station transport observer must first observe a real authorized project Event" }).toBe(true);
    await observedDelivery(bob, flows, realm, strandId, `Logistics confirms three trucks and driver assignments. ${stamp}`);
    await observedDelivery(carol, flows, realm, strandId, `Audit confirms the sealed supply manifest. ${stamp}`);
    checkpoint("all three Stations exchange and decrypt encrypted project reports");
    auditRealm = await carol.page.createRealm({ title: `Independent relief audit archive ${stamp}`, summary: "The auditor retains an independent encrypted workspace after leaving the shared operation.", joinRule: "invite", mlsActivated: true });
    const auditStrandId = await createFirstDiscussionFromSetup(carol.page.page, auditRealm, "Independent audit");
    expect(auditRealm).not.toBe(realm);
    expect(auditStrandId).not.toBe(strandId);
    await carol.page.gotoTimelineRealm(realm, { strandId });
    checkpoint("auditor creates an independent encrypted audit Realm at Station three");

    await bob.page.page.bringToFront();
    if (admission === "late-welcome") {
      // After the first outage the current document may stay on canonical
      // HTTP (websocket-binding §8). The three deliveries above prove live
      // catch-up. Start the separate socket outage with a fresh transport.
      await bob.page.page.reload({ waitUntil: "domcontentloaded" });
      await expect(bob.page.page).toHaveURL(url => matchesRealmChatRoute(url, realm!, strandId));
      await bob.page.expectTimelineEventVisible(kickoff, 120_000);
      await expect(bob.page.page.locator(".chat-panel.initial-sync-complete")).toBeVisible({ timeout: 120_000 });
      await expect(bob.page.page.locator(".connection-status .status-label")).toHaveText("Online", { timeout: 120_000 });
      // A readable history does not establish a current MLS authoring cut.
      // Prove that the restored sender can still write before cutting HTTP.
      const ready = `Logistics verifies dispatch readiness after recovery. ${stamp}`;
      await observedDelivery(bob, flows, realm, strandId, ready);
      await bob.page.waitForTimelineEventSettled(ready, 120_000);
      checkpoint("restored logistics can author an encrypted report before the independent offline test");
    }
    await expectComposerReadyBeforeDisconnect(bob.page.page);
    const beforeOffline = bobMessages.length;
    const queued = `Offline logistics report: truck 2 loaded and awaiting dispatch. ${stamp}`;
    const missed = `Coordinator update during logistics outage: use gate B. ${stamp}`;
    await expect.poll(() => outage!.stats().active_sockets, {
      timeout: 120_000, message: "logistics has an active WebSocket before the report outage",
    }).toBeGreaterThan(0);
    const offlineEvent = await admitted(bob.page.page, "ak.message.create", realm, async () => {
      const retiredBefore = outage!.stats().retired_sockets;
      await outage!.disconnect();
      expect(outage!.stats().retired_sockets, "this outage retires its established WebSockets too").toBeGreaterThan(retiredBefore);
      await bob.page.page.locator(".chat-input").fill(queued);
      await submitOrdinaryComposerDraft(bob.page.page, queued);
      await expect(bob.page.page.locator(".chat-input")).toHaveValue("");
      await expect(bob.page.timelineEvent(queued).locator(".message-send-status.is-queued-offline")).toBeVisible({ timeout: 60_000 });
      await observedDelivery(alice, [alice, carol], realm!, strandId, missed);
      await expect(bob.page.page.locator(".chat-message").filter({ hasText: missed })).toHaveCount(0);
      await expect(alice.page.page.locator(".chat-message").filter({ hasText: queued })).toHaveCount(0);
      await expect(carol.page.page.locator(".chat-message").filter({ hasText: queued })).toHaveCount(0);
      checkpoint("logistics queues one durable report offline and misses an accepted remote update");
      await outage!.reconnect();
    });
    expect(offlineEvent.payload?.strand_id).toBe(strandId);
    expect(JSON.stringify(offlineEvent).includes(queued)).toBe(false);
    for (const reader of flows) await expect(reader.page.page.locator(".chat-message").filter({ hasText: queued })).toHaveCount(1, { timeout: 120_000 });
    await bob.page.waitForTimelineEventSettled(queued, 120_000);
    await expect(bob.page.timelineEvent(queued).locator(".message-send-status")).toHaveCount(0);
    await expect(bob.page.page.locator(".chat-message").filter({ hasText: missed })).toHaveCount(1, { timeout: 120_000 });
    await outage!.disconnect();
    await outage!.reconnect();
    await bob.page.page.reload({ waitUntil: "domcontentloaded" });
    await expect(bob.page.page).toHaveURL(url => matchesRealmChatRoute(url, realm!, strandId));
    await bob.page.expectTimelineEventVisible(queued, 120_000);
    await expect(bob.page.page.locator(".chat-message").filter({ hasText: queued })).toHaveCount(1);
    expect(new Set(bobMessages.slice(beforeOffline).map(event => event.event_id))).toEqual(new Set([String(offlineEvent.event_id)]));
    expect(new Set(bobMessages.slice(beforeOffline).map(event => event.digest)).size, "retries keep the exact signed Event bytes").toBe(1);
    checkpoint("reconnect catches up and accepts the original queued Event once; another reconnect and reload do not duplicate it");

    let heldEvent: IngressEvent | undefined;
    let captureHeld!: () => void;
    const captured = new Promise<void>(resolve => { captureHeld = resolve; });
    const held = new Promise<boolean>(resolve => { releaseHeld = resolve; });
    let armed = true;
    await bob.page.page.route(url => url.pathname === "/_arkret/self/events", async route => {
      const event = decodeIngressEvents(route.request().postData()).find(event => event.kind === "ak.message.create" && eventIsInRealm(event, realm));
      if (!armed || !event) { await route.continue(); return; }
      armed = false; heldEvent = event; captureHeld();
      if (await held) await route.continue(); else await route.abort("aborted");
    });
    const forbiddenReport = `Revoked dispatch instruction must never be accepted. ${stamp}`;
    await bob.page.page.bringToFront();
    // Reload restores the accepted queue with an empty composer. Only a
    // nonempty draft can expose the pre-revocation Send capability.
    const composer = bob.page.page.locator(".chat-input");
    await expect(composer).toHaveValue("", { timeout: 120_000 });
    await composer.fill(forbiddenReport);
    await submitOrdinaryComposerDraft(bob.page.page, forbiddenReport, { timeout: 120_000 });
    await expect.poll(() => heldEvent !== undefined, { timeout: 120_000 }).toBe(true);
    await captured;
    expect(heldEvent!.payload?.strand_id).toBe(strandId);
    expect(JSON.stringify(heldEvent).includes(forbiddenReport)).toBe(false);
    await alice.page.openRealmPermissionEditor(realm);
    await alice.page.page.locator(".cap-grant-id-input input").fill(bobGrant);
    await alice.page.page.locator(".cap-grant-subject-input input").fill(canonicalJson({ principal_id: bob.user.id, station_id: colandServiceId("server2") }));
    const revoked = await admitted(alice.page.page, "ak.capability.revoke", realm, () => alice.page.page.locator(".cap-revoke-submit-button").click());
    expect(revoked.payload?.grant_id).toBe(bobGrant);
    let sourceCutRetries = 0;
    const refusal = bob.page.page.waitForResponse(async response => {
      if (response.request().method() !== "POST"
        || new URL(response.url()).pathname !== "/_arkret/self/events"
        || !decodeIngressEvents(response.request().postData()).some(event => event.event_id === heldEvent!.event_id)) return false;
      if (response.status() !== 503) return true;
      // The origin can chase the revocation while rebinding public MLS
      // evidence under its source lock. Only registered zero-write temporary
      // unavailability may precede the actual current-capability decision.
      const problem = await response.json();
      expect(wireErrCode(problem)).toBe("temporarily_unavailable");
      expect(problem.commit === undefined && problem.commits === undefined).toBe(true);
      sourceCutRetries++;
      return false;
    }, { timeout: 120_000 });
    releaseHeld!(true);
    const denied = await refusal;
    const deniedProblem = await denied.json();
    const deniedCode = wireErrCode(deniedProblem);
    await testInfo.attach("relief-delayed-write-refusal", {
      contentType: "application/json", body: JSON.stringify({ status: denied.status(),
        code: registeredProblems.has(deniedCode ?? "") ? deniedCode : "other",
        reason_code: registeredReasons.has(deniedProblem?.reason_code) ? deniedProblem.reason_code : "unclassified",
        has_commit: deniedProblem?.commit !== undefined || deniedProblem?.commits !== undefined,
        epoch_update_required: deniedProblem?.reason_code === "epoch_update_required",
        detail_fingerprint: typeof deniedProblem?.detail === "string"
          ? createHash("sha256").update(deniedProblem.detail).digest("hex") : null,
        detail_categories: typeof deniedProblem?.detail === "string"
          ? ["checkpoint", "revision", "epoch", "source", "governance", "capability", "authority", "digest", "concurrent", "transaction", "snapshot"]
            .filter(term => deniedProblem.detail.toLowerCase().includes(term)) : [],
      }),
    });
    expect(denied.status()).toBe(403);
    expect(deniedCode).toBe("capability_denied");
    expect(deniedProblem.commit).toBeUndefined();
    expect(deniedProblem.commits).toBeUndefined();
    await testInfo.attach("relief-origin-cut-retries", {
      contentType: "application/json", body: JSON.stringify({ retryable_source_cut_responses: sourceCutRetries }),
    });
    expect(new Set(bobMessages.filter(event => event.event_id === heldEvent!.event_id)
      .map(event => event.digest)).size, "revocation retries keep the original signed Event").toBe(1);
    await alice.page.gotoTimelineRealm(realm, { strandId });
    const afterRevoke = `Coordinator publishes the final route; logistics now has read-only access. ${stamp}`;
    await observedDelivery(alice, flows, realm, strandId, afterRevoke);
    for (const reader of [alice, carol]) await expect(reader.page.page.locator(".chat-message").filter({ hasText: forbiddenReport })).toHaveCount(0);
    // A signed EventId is canonical before admission too. Its failed intent
    // remains local; the send-status marker distinguishes it from accepted history.
    const refusedIntent = bob.page.timelineEvent(forbiddenReport);
    await expect(refusedIntent.locator(".message-send-status")).toHaveClass(/\bis-failed\b/);
    await expect(refusedIntent.locator(".message-send-status.is-pending")).toHaveCount(0);
    expect(cuts.get(realm)!.members.size, "revoking writing does not remove membership or reading access").toBe(3);
    checkpoint("the authority rejects a real pre-signed delayed write after capability revocation while logistics keeps reading");

    await carol.page.gotoRealmAdminSection(realm, "repair");
    const left = await admitted(carol.page.page, "ak.member.state", realm, async () => {
      await carol.page.page.locator(".leave-realm-button").click();
      await carol.page.page.locator(".leave-realm-confirm-button").click();
    });
    expect(left.payload).toMatchObject({ member_actor_id: accountActorId(carol.user.id, "server3"), membership: "leave" });
    await expect(carol.page.page.locator(".realm-settings-content > .write-status")).toContainText(/^left /, { timeout: 120_000 });
    await alice.page.gotoTimelineRealm(realm, { strandId });
    await expect.poll(() => {
      const cut = cuts.get(realm!);
      return !!cut && coveredAfter(cut, initialCut) && cut.members.size === 2
        && !cut.members.has(canonicalJson(accountActorId(carol.user.id, "server3")))
        && cut.revision !== initialCut.revision;
    }, { timeout: 180_000 }).toBe(true);
    const final = `Relief operation completed after auditor departure; remaining Stations retain authorized access. ${stamp}`;
    const finalEvent = await observedDelivery(alice, [alice, bob], realm, strandId, final);
    checkpoint("auditor leaves through Station three; remaining members cover the new membership with a later MLS epoch and continue delivery");
    for (const member of [alice, bob]) {
      await member.page.page.reload({ waitUntil: "domcontentloaded" });
      await expect(member.page.page).toHaveURL(url => matchesRealmChatRoute(url, realm!, strandId));
      for (const body of [kickoff, queued, missed, afterRevoke, final]) {
        const deadline = Date.now() + 120_000;
        await revealTimelineEvent(member.page.page, member.page.timelineEvent(body), 120_000);
        await expect(member.page.page.locator(".chat-message").filter({ hasText: body }), `${member.server} retains accepted history after departure and cold reload`).toHaveCount(1, { timeout: Math.max(1, deadline - Date.now()) });
      }
      if (member === bob) {
        const deadline = Date.now() + 120_000;
        await revealTimelineEvent(member.page.page, member.page.timelineEvent(forbiddenReport), 120_000);
        await expect(member.page.timelineEvent(forbiddenReport).locator(".message-send-status")).toHaveClass(/\bis-failed\b/, { timeout: Math.max(1, deadline - Date.now()) });
        await expect(member.page.timelineEvent(forbiddenReport).locator(".message-send-status.is-pending")).toHaveCount(0);
      } else {
        await expect(member.page.timelineEvent(forbiddenReport)).toHaveCount(0);
      }
    }
    await carol.page.gotoTimelineRealm(auditRealm, { strandId: auditStrandId });
    await expect(carol.page.page.locator(".connection-status .status-label")).toHaveText("Online", { timeout: 120_000 });
    const auditEvent = await observedDelivery(carol, [carol], auditRealm, auditStrandId, `Auditor archives the completed relief manifest after departing the shared operation. ${stamp}`);
    checkpoint("departed auditor stays authorized and commits an encrypted report in the independent audit Realm");
    await carol.page.page.goto(`/chat/${encodeURIComponent(realm)}/${encodeURIComponent(strandId)}`);
    await carol.page.page.reload({ waitUntil: "domcontentloaded" });
    await expect(carol.page.page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
    await expect(carol.page.page.locator(".connection-status .status-label")).toHaveText("Online", { timeout: 120_000 });
    await expect(carol.page.page.locator(".connection-status .sync-cursor")).toContainText("ak:cursor:", { timeout: 120_000 });
    await expect.poll(() => transports.get("server3")!.stats().active_sockets, { timeout: 120_000 }).toBeGreaterThan(0);
    // An empty composer is disabled even for an authorized writer. If the
    // departed route still renders an editable draft, test it with content.
    const departedComposer = carol.page.page.locator(".chat-input");
    if (await departedComposer.isVisible() && await departedComposer.isEditable()) {
      await departedComposer.fill("Departed auditor cannot publish.");
      await expect(carol.page.page.locator(".chat-input-hint")).toHaveCount(0);
    }
    await expect(carol.page.page.locator(".send-chat-button:enabled")).toHaveCount(0);
    await expect(carol.page.page.locator(".chat-message").filter({ hasText: final })).toHaveCount(0);
    expect(transports.get("server3")!.hasReceivedEvent(String(finalEvent.event_id)), "the departed client's observed WebSocket rails expose no post-leave Event, even as undecryptable ciphertext").toBe(false);
    await expect(carol.page.page.locator(".connection-status .status-label")).toHaveText("Online");
    writeFileSync(testInfo.outputPath("relief-security.json"), JSON.stringify({ denied_event_id: heldEvent!.event_id, denied_status: denied.status(), denied_code: "capability_denied", initial_epoch: initialCut.epoch, final_epoch: cuts.get(realm)!.epoch, departed_received_post_leave_event: false,
      departed_account_online: true, departed_active_sockets: transports.get("server3")!.stats().active_sockets,
      departed_archive_write_committed: true, audit_realm: auditRealm, audit_event_id: auditEvent.event_id,
      outage: outage!.stats() }, null, 2));
    checkpoint("cold readers retain accepted history exactly once, rejected content stays absent, and the departed member cannot send or see post-leave content");
  } catch (error) {
    for (const flow of flows) {
      try {
        writeFileSync(testInfo.outputPath(`relief-ui-${flow.server}.json`), JSON.stringify({
          path: new URL(flow.page.page.url()).pathname,
          status: await flow.page.page.locator(".chat-status, .chat-compose-status, .write-status, .message-send-status, .chat-message-error").allTextContents(),
          send_buttons: await flow.page.page.locator(".send-chat-button").evaluateAll(nodes => nodes.map(node => ({ disabled: (node as HTMLButtonElement).disabled }))),
          connection: await flow.page.page.locator(".connection-status .status-label").allTextContents(),
          convergence: await flow.page.page.locator(".connection-status .last-error, .epoch-update-required-banner").allTextContents(),
          local_history: realm ? await Promise.all([...reportRefs].map(async event => ({ event_id: event, ...await readOrdinaryHistoryDiagnostic(flow.page.page, realm!, event) }))) : [],
          accepted_project_events: [...reportRefs].map(event => ({ event_id: event, fetched_over_http: fetchedReports.get(flow.server)?.has(event) ?? false, observed_over_websocket: transports.get(flow.server)?.hasReceivedEvent(event) ?? false })),
          completed_reads: Object.fromEntries(reads.get(flow.server) ?? []),
          timeline_layout: await flow.page.page.locator(".message-list").evaluateAll(nodes => nodes.map(node => ({
            height: node.clientHeight, scroll_height: node.scrollHeight,
            virtual_height: (node.querySelector(".virtual-timeline") as HTMLElement | null)?.style.height ?? "",
            has_empty_notice: !!node.querySelector(".discussion-empty"),
          }))),
          active_discussions: await flow.page.page.locator(".channel-item.active").allTextContents(),
          mls_runtime: [...(runtimeDiagnostics.get(flow.server)?.values() ?? [])],
          message_states: await flow.page.page.locator(".chat-message-row").evaluateAll(nodes => nodes.map(node => ({ id: node.id, class: node.className,
            crypto_classes: Array.from(node.querySelectorAll(".crypto-status-row")).map(child => child.className),
            project_body: (node.querySelector(".event-body")?.textContent ?? "").slice(0, 768),
          }))),
        }, null, 2));
      } catch { /* Preserve the original business failure when a page has closed. */ }
    }
    throw error;
  } finally {
    releaseHeld?.(false);
    await outage?.reconnect().catch(() => {});
    for (const [server, samples] of runtimeDiagnostics) writeFileSync(testInfo.outputPath(`relief-runtime-${server}.json`), JSON.stringify([...samples.values()], null, 2));
    writeFileSync(testInfo.outputPath("relief-response-failures.json"), JSON.stringify(failures, null, 2));
    await testInfo.attach("relief-progress", { path: testInfo.outputPath("relief-progress.json"), contentType: "application/json" }).catch(() => {});
    await Promise.allSettled(flows.map(flow => flow.page.close()));
  }
}

test("three Stations deliver relief supplies through concurrent admission, offline replay, revoked writes and member departure @cross-station-relief-gate", async ({ browser, request }, testInfo) => {
  await runReliefProject("concurrent", browser, request, testInfo);
});

test("three Stations deliver relief supplies through late Welcome, offline replay, revoked writes and member departure @cross-station-relief-gate", async ({ browser, request }, testInfo) => {
  await runReliefProject("late-welcome", browser, request, testInfo);
});

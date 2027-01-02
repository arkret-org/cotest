import { scenarioTiming } from "../../helpers/scenario-timing";
import { prepareHolderPreferenceReset } from "../../helpers/holder-preference";
import { expect, test } from "../../helpers/arkret-test";
import { assertAuthoritySubmitOutcome } from "../../helpers/coland-api";
import { readScopeMlsGroupCurrentApi } from "../../helpers/coland-api/mls";
import { eventIsInRealm, decodeEventIngressBody, ingressEvents } from "../../helpers/event-ingress";
import { observeRequestCost } from "../../helpers/request-cost";
import { openDpopUserPage } from "../../helpers/users";

test("NET-04 ten stable encrypted Realms share device reads after an ordinary message and Account Data update", async ({
  browser, request,
}, testInfo) => {
  test.setTimeout(1_200_000);
  let cost!: ReturnType<typeof observeRequestCost>;
  const timing = scenarioTiming("register");
  const owner = await openDpopUserPage(browser, request, "ten-mls-realms", {
    beforeNavigate: async page => { cost = observeRequestCost(page); },
  });
  if (!owner) throw new Error("Ten-Realm acceptance requires a real registered device");
  const holder = owner.page;
  const page = holder.page;
  const stamp = Date.now();
  const realms = new Set<string>();
  let sampleStart: number | undefined;
  let messageId: string | undefined;
  let preferenceRevision: number | undefined;
  try {
    timing.mark("recovery-key");
    await holder.completeRecoveryKeySetupIfPrompted();
    const key = owner.session.recoveryKey;
    if (!key) throw new Error("The registered device has no confirmed account recovery key");
    for (let i = 0; i < 10; i++) {
      timing.mark("create-realm");
      const realm = await holder.createRealmWithDiscussion({
        title: `MLS budget ${stamp} ${i}`, joinRule: "invite", historyAccess: "since_join", mlsActivated: true,
      });
      timing.mark("recover-group");
      await holder.completeMlsAccountRecoveryIfPrompted(key);
      timing.mark("verify-group");
      const current = await readScopeMlsGroupCurrentApi(request, await holder.currentSessionGrant(), realm);
      expect(current?.covered_key_access_revision).toBeDefined();
      expect(current!.covered_key_access_revision).toBe(current!.current_key_access_revision);
      // A settled encrypted send exercises the actual local checkpoint in each Realm.
      timing.mark("first-message");
      await holder.sendTimelineMessage(realm, `settle MLS Realm ${stamp} ${i}`);
      realms.add(realm);
    }
    expect(realms.size).toBe(10);
    timing.mark("wait-for-idle");
    const last = [...realms].at(-1)!;
    await expect.poll(() => cost.boardReadsIdleFor(3000), { timeout: 90_000 }).toBe(true);
    timing.mark("steady-message-and-preference");
    sampleStart = cost.mark("ordinary-messages");
    const [accepted] = await Promise.all([
      page.waitForResponse(response => response.request().method() === "POST"
        && new URL(response.url()).pathname === "/_arkret/self/events"
        && ingressEvents(decodeEventIngressBody(response.request().postDataJSON()))
          .some(event => eventIsInRealm(event, last) && event.kind === "ak.message.create")),
      holder.sendTimelineMessage(last, `stable Realm message ${stamp}`),
    ]);
    const event = ingressEvents(decodeEventIngressBody(accepted.request().postDataJSON()))
      .find(row => eventIsInRealm(row, last) && row.kind === "ak.message.create")!;
    expect(event.payload?.encrypted_content).toBeTruthy();
    assertAuthoritySubmitOutcome(await accepted.json(), event, "ten-Realm steady message");
    messageId = event.event_id;
    const preference = prepareHolderPreferenceReset(request, owner.session, () => holder.currentSessionGrant());
    preferenceRevision = await preference.submit();
    expect(preferenceRevision).toBe(1);
    // Observe a full discovery interval after the Account and Realm writes.
    timing.mark("discovery-interval");
    await page.waitForTimeout(30_000);
    timing.mark("verify-cost");
    const sample = await cost.snapshot(sampleStart);
    const viewer = sample.http.filter(row => row.path === "/_arkret/self/account/viewer");
    const claims = sample.http.filter(row => row.path === "/_arkret/self/keys/keypackages/claim"
      || row.path === "/_arkret/self/keys/keypackage-claims/resolve"
      || row.path === "/_arkret/self/mls/first-leaves/reconcile");
    const idleReads = sample.http.filter(({ public_scan: scan }) =>
      scan && realms.has(scan.realm) && scan.realm !== last);
    expect(viewer.length, "an unrelated change must not reread the device list once per Realm").toBeLessThan(10);
    expect(claims).toHaveLength(0);
    expect(idleReads, "the other nine complete Realm streams require no new history").toHaveLength(0);
  } finally {
    try {
      const sample = await cost.snapshot(sampleStart);
      await timing.attach(testInfo);
      await testInfo.attach("ten-realm-mls-cost", { contentType: "application/json", body: JSON.stringify({
        ready_realms: realms.size, accepted_message: messageId, account_data_revision: preferenceRevision,
        steady_window_started: sampleStart !== undefined, sample,
      }) });
    } finally {
      cost.dispose();
      await holder.close();
    }
  }
});

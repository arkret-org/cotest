import { readOutboundVaults } from "./outbound-vault";
import { expect, type Page, type Request, type Route } from "@playwright/test";
import { assertAuthoritySubmitOutcome } from "./coland-api";
import { eventIsInRealm, decodeIngressEvents } from "./event-ingress";

export type CardPlacementFault = "card-before-send" | "card-create-response-lost";

// Cut the real request or its accepted response. Only public coordinates leave
// the holder vault; neither private content nor signing material is attached.
export async function installCardPlacementFault(page: Page, realm: string, fault: CardPlacementFault, cardTitle: string) {
  const submit = ({ pathname }: URL) => pathname === "/_arkret/self/events";
  let original: string | undefined;
  const ids = new Set<string>();
  let createId: string | undefined;
  let cutId: string | undefined;
  let acceptedCommit: string | undefined;
  let active = true;
  const selected = (request: Request) => {
    if (request.method() !== "POST" || !submit(new URL(request.url()))) return [];
    return decodeIngressEvents(request.postData(), { context: "card placement recovery" }).filter(event => {
      if (!eventIsInRealm(event, realm)) return false;
      if (event.kind === "ak.strand.create") {
        const object = event.payload?.object as { tracks?: { synthesis?: { profile?: string } } } | undefined;
        if (object?.tracks?.synthesis?.profile !== "kanban_card") return false;
        createId ??= event.event_id;
        ids.add(String(event.event_id));
        expect(event.payload?.initial_placement).toMatchObject({
          board_space_id: expect.any(String), target_space_id: expect.any(String), rank: expect.any(String),
        });
      } else return false;
      original ??= request.postData()!;
      expect(request.postData() === original, "card creation must resume the frozen original").toBe(true);
      return true;
    });
  };
  const observe = (request: Request) => { selected(request); };
  page.on("request", observe);
  const handler = async (route: Route) => {
    const [event] = selected(route.request());
    if (!active || !event) { await route.continue(); return; }
    if (!cutId && fault !== "card-before-send") {
      const response = await route.fetch();
      if (!response.ok()) { await route.fulfill({ response }); return; }
      const outcome = await response.json();
      assertAuthoritySubmitOutcome(outcome, event, "real card response-loss cut");
      acceptedCommit = String(outcome.commit.commit_id);
    }
    cutId ??= String(event.event_id);
    expect(event.event_id).toBe(cutId);
    await route.abort("connectionfailed");
  };
  await page.route(submit, handler);
  return {
    async restartAtCut(restartClient?: (installObserver: (page: Page) => void) => Promise<Page>) {
      await expect.poll(() => cutId, { timeout: 120_000 }).toBeTruthy();
      expect(ids.size).toBe(1);
      if (fault !== "card-before-send") expect(acceptedCommit).toMatch(/^ak:stream_commit:/);
      const createId = [...ids][0];
      if (!createId) throw new Error("card cut has no original create identity");
      if (fault === "card-before-send") {
        const items = (await readOutboundVaults(page)).flatMap(({ state }) => state.items);
        expect(items.filter(item => item.submission.event_id === createId)).toHaveLength(1);
        const card = page.locator(".kanban-card").filter({ hasText: cardTitle });
        await expect(card).toHaveCount(1);
        await expect(card).toHaveClass(/\bis-draft\b/);
      }
      const url = page.url();
      let processRestarted = false;
      if (restartClient) {
        const originalPage = page;
        const originalContext = page.context();
        originalPage.off("request", observe);
        let observedPage: Page | undefined;
        page = await restartClient(candidate => {
          if (observedPage) throw new Error("card recovery observer must own exactly one replacement Page");
          observedPage = candidate;
          candidate.on("request", observe);
        });
        expect(observedPage === page, "observe recovery before the replacement Page's first navigation").toBe(true);
        expect(originalPage.isClosed()).toBe(true);
        expect(page.context()).not.toBe(originalContext);
        active = false;
        // Initial navigation can already recover the queued original. Its
        // observer stays attached through the return to the original route.
        await page.goto(url, { waitUntil: "domcontentloaded" });
        processRestarted = true;
      } else {
        await page.reload({ waitUntil: "domcontentloaded" });
        active = false;
        await page.unroute(submit, handler);
      }
      return { fault, original_create: createId, accepted_commit: acceptedCommit ?? null,
        runtime_reloaded: true, browser_process_restarted: processRestarted };
    },
    async assertOneCardAndPlacement() {
      expect([...ids]).toEqual([createId]);
      return { creates: ids.size, exact_originals: true };
    },
    async dispose() { active = false; await page.unroute(submit, handler); page.off("request", observe); },
  };
}

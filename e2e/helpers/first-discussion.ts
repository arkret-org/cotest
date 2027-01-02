import { expect, type Page, type Request } from "@playwright/test";
import { assertAuthoritySubmitOutcome, retypeEventDerivedId } from "./coland-api";
import { decodeIngressEvents, eventIsInRealm } from "./event-ingress";
import { exactEventResponse } from "./exact-event-response";

// A browser-owned login must publish through its own device. An empty Realm
// has no default discussion, so retain the exact accepted Strand across logins.
export async function openEmptyRealmFromSetup(page: Page, realmId: string) {
  await page.bringToFront();
  const done = page.locator(".realm-setup-done");
  await expect(done.locator(".selected-realm-id")).toHaveAttribute("aria-label", realmId);
  await done.getByRole("link", { name: "Open Realm", exact: true }).click();
}

export async function createFirstDiscussionFromSetup(page: Page, realmId: string, title: string) {
  await openEmptyRealmFromSetup(page, realmId);
  return createFirstDiscussionFromGuide(page, realmId, title);
}

export async function prepareFirstDiscussion(page: Page, title: string) {
  await page.locator(".realm-start").getByRole("button", { name: "Create a chat", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "New Chat", exact: true });
  await dialog.getByRole("textbox", { name: "Title", exact: true }).fill(title);
  return dialog.locator(".create-channel-button");
}

export async function createFirstDiscussionFromGuide(page: Page, realmId: string, title: string) {
  const create = await prepareFirstDiscussion(page, title);
  const discussion = (request: Request) => {
    if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return;
    return decodeIngressEvents(request.postData()).find(event =>
      event.kind === "ak.strand.create" && eventIsInRealm(event, realmId));
  };
  const terminal = exactEventResponse();
  const [response] = await Promise.all([
    page.waitForResponse(candidate => !!discussion(candidate.request()) && terminal(candidate), { timeout: 90_000 }),
    create.click(),
  ]);
  expect(response.ok(), "first discussion must be accepted").toBe(true);
  const event = discussion(response.request())!;
  assertAuthoritySubmitOutcome(await response.json(), event, "first discussion");
  expect(event.payload?.object).toMatchObject({
    realm_id: realmId, tracks: { discussion: { profile: "discussion", primary: true } },
  });
  const strandId = retypeEventDerivedId(String(event.event_id), "strand");
  await expect(page.locator(".realm-content-selected-name")).toHaveText(title, { timeout: 60_000 });
  return strandId;
}

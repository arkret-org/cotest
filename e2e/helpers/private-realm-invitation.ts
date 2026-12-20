import { readFile } from "node:fs/promises";
import { expect, type Page, type Response } from "@playwright/test";
import { selectProductOptionByLabel } from "./product-select";
import { assertAuthoritySubmitOutcome } from "./coland-api";
import { escrowAtGovernor } from "./station-runtime";
import type { JointUserPage } from "./users";

async function openAdmission(holder: JointUserPage, realm: string) {
  await holder.page.goto("/account/invite-locator", { waitUntil: "domcontentloaded" });
  await holder.dismissPassiveBlockingPrompts();
  await holder.page.getByRole("textbox", { name: "Realm ID", exact: true }).fill(realm);
}

async function step(page: Page, key: string, action: string, inputs: string[], filename?: string) {
  const panel = page.locator(".mls-private-admission");
  await selectProductOptionByLabel(panel.locator(".admission-operation"), action);
  const fields = panel.locator(".private-json-input");
  for (const [index, json] of inputs.entries()) {
    const field = fields.nth(index);
    const [chooser] = await Promise.all([page.waitForEvent("filechooser"),
      field.getByRole("button", { name: "Open JSON file", exact: true }).click()]);
    await chooser.setFiles({ name: "private.json", mimeType: "application/json", buffer: Buffer.from(json) });
    await expect.poll(async () => await field.getByRole("textbox").inputValue() === json,
      { message: "The device loaded the original private JSON" }).toBe(true);
  }
  // Only report the step and HTTP status. Private handoff material must
  // never be copied into assertion diagnostics.
  const statuses: string[] = [];
  const observe = (response: Response) => {
    const path = new URL(response.url()).pathname;
    if (path.startsWith("/_arkret/")) {
      const operation = path === "/_arkret/self/mls/join-receipts/issue" ? "issue" :
        path.startsWith("/_arkret/open/") ? "open" : "other";
      statuses.push(`${operation} ${response.status()}`);
    }
  };
  page.on("response", observe);
  try {
    const submit = panel.getByRole("button", { name: action, exact: true });
    const success = key === "publish" ? "Membership accepted"
      : key === "escrow" ? "Governance Station accepted the timeout compensation"
      : "Saved to private device storage";
    const saved = panel.getByText(success, { exact: true });
    const refused = panel.getByText(/^Request failed\. Check the Realm/);
    if (key === "export_claim") {
      // The committer may still be receiving J. Only retry the local read.
      await expect(async () => {
        await submit.click();
        await expect(saved).toBeVisible({ timeout: 1_000 });
      }).toPass({ timeout: 90_000, intervals: [250, 500, 1_000] });
    } else {
      await submit.click();
      await expect(saved.or(refused), action).toBeVisible({ timeout: 90_000 });
      await expect(saved, `${action} (${statuses.join(", ")})`).toBeVisible();
    }
  } finally {
    page.off("response", observe);
  }
  if (!filename) return "";
  const [download] = await Promise.all([
    page.waitForEvent("download"), panel.getByRole("button", { name: "Export signed JSON" }).click(),
  ]);
  try {
    expect(download.suggestedFilename()).toBe(filename);
    const file = await download.path();
    if (!file) throw new Error("private handoff download unavailable");
    return await readFile(file, "utf8");
  } finally { await download.delete(); }
}


async function acceptPrivateRealmMembership(committer: JointUserPage, target: JointUserPage, realm: string,
  prepareMembership: () => Promise<void>) {
  await openAdmission(target, realm);
  await step(target.page, "prepare_event", "Prepare the next join for private admission", []);
  await prepareMembership();
  await openAdmission(target, realm);
  const event = await step(target.page, "load_event", "Load the saved signed membership Event", [], "mls-member-event.json");
  await committer.page.goto(`/realms/${realm}/members`, { waitUntil: "domcontentloaded" });
  await committer.dismissPassiveBlockingPrompts();
  await expect(committer.page.locator(".mls-private-admission").getByRole("textbox", { name: "Realm ID", exact: true })).toHaveValue(realm);
  const settings = await step(committer.page, "settings", "Export my committer device and verified group state", [], "mls-reservation-settings.json");
  const reservation = await step(target.page, "sign", "Sign reservation with this device", [event, settings], "mls-join-reservation.json");
  const receipt = await step(committer.page, "issue", "Import reservation and request Station receipt", [event, reservation], "mls-join-admission-receipt.json");
  const original = JSON.parse(event);
  const [response] = await Promise.all([
    target.page.waitForResponse(reply => {
      const request = reply.request();
      return request.method() === "POST" && new URL(reply.url()).pathname === "/_arkret/self/events"
        && request.postDataJSON()?.event?.event_id === original.event_id;
    }, { timeout: 90_000 }),
    step(target.page, "publish", "Submit membership with signed receipt", [event, receipt]),
  ]);
  const outcome = await response.json();
  assertAuthoritySubmitOutcome(outcome, original, "reserved private membership");
  await committer.page.bringToFront();
  const candidate = await step(committer.page, "export_claim", "Export the signed claim and candidate tree",
    [receipt], "mls-claim-candidate.json");
  await target.page.bringToFront();
  const delivery = await step(target.page, "sign_compensation", "Sign join timeout compensation",
    [event, receipt, candidate], "mls-timeout-submission.json");
  const imported = await escrowAtGovernor(outcome.commit, delivery);
  await committer.page.bringToFront();
  await step(committer.page, "escrow", "I confirm the governance Station completed private escrow",
    [delivery, imported]);
  await target.page.bringToFront();
  return { event_id: original.event_id as string, commit_id: String(outcome.commit.commit_id),
    stream_position: Number(outcome.commit.stream_position) };
}

/** Authorize this existing member's new device through its own signed first-leaf allocation. */
export async function admitExistingMemberDevice(committer: JointUserPage, target: JointUserPage, realm: string) {
  await committer.page.bringToFront();
  await committer.gotoAppPanel(`/realms/${encodeURIComponent(realm)}/members`, ".realm-members-panel");
  await committer.dismissPassiveBlockingPrompts();
  const settings = await step(committer.page, "settings",
    "Export my committer device and verified group state", [], "mls-reservation-settings.json");
  await target.page.bringToFront();
  await openAdmission(target, realm);
  const allocation = await step(target.page, "sign_leaf",
    "Sign first or replacement leaf allocation", [settings], "mls-leaf-allocation.json");
  await committer.page.bringToFront();
  await step(committer.page, "leaf", "Import leaf allocation", [allocation]);
  await committer.gotoAppPanel(`/chat/${encodeURIComponent(realm)}`, ".chat-panel");
  await expect(committer.page.locator(".chat-panel.initial-sync-complete")).toBeVisible({ timeout: 120_000 });
  await target.gotoTimelineRealm(realm);
}

export async function acceptPrivateRealmInvitation(committer: JointUserPage, target: JointUserPage, realm: string) {
  return acceptPrivateRealmMembership(committer, target, realm, () => target.acceptInviteFromNotifications(realm, true));
}

export async function acceptPrivateRealmInviteLink(committer: JointUserPage, target: JointUserPage, realm: string, link: string) {
  const accepted = await acceptPrivateRealmMembership(committer, target, realm, async () => {
    await target.page.goto("/realms/manage", { waitUntil: "domcontentloaded" });
    await target.dismissPassiveBlockingPrompts();
    const join = target.page.locator(".realm-invite-links");
    await join.getByLabel("Paste invitation link after signing in", { exact: true }).fill(link);
    await join.locator(".realm-invite-link-confirm").click();
    await expect(join.locator(".realm-invite-link-message")).toContainText("Signed membership Event saved on this device.", { timeout: 90_000 });
  });
  await target.gotoTimelineRealm(realm);
  await expect(target.page.locator(".connection-status .status-label")).toHaveText(/^Online(?:$|:)/, { timeout: 90_000 });
  await expect(target.page.locator(".connection-status .sync-cursor")).toContainText("ak:cursor:", { timeout: 90_000 });
  return accepted;
}

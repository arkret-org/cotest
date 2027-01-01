import { expect } from "@playwright/test";
import { assertAuthoritySubmitOutcome } from "./coland-api";
import type { JointUserPage } from "./users";

async function openAdmission(holder: JointUserPage, realm: string) {
  await holder.page.goto("/account/invite-locator", { waitUntil: "domcontentloaded" });
  await holder.dismissPassiveBlockingPrompts();
  await holder.page.getByRole("textbox", { name: "Realm ID", exact: true }).fill(realm);
}

async function acceptPrivateRealmMembership(committer: JointUserPage, target: JointUserPage, realm: string,
  prepareMembership: () => Promise<void>) {
  await committer.page.bringToFront();
  await target.page.bringToFront();
  const [response] = await Promise.all([
    target.page.waitForResponse(reply => {
      const request = reply.request();
      return request.method() === "POST" && new URL(reply.url()).pathname === "/_arkret/self/events"
        && request.postDataJSON()?.mls_join_keypackage_grant?.realm_id === realm;
    }, { timeout: 90_000 }),
    prepareMembership(),
  ]);
  const outcome = await response.json();
  const original = response.request().postDataJSON().event;
  assertAuthoritySubmitOutcome(outcome, original, "membership grant");
  await committer.page.bringToFront();
  await target.page.bringToFront();
  return { event_id: original.event_id as string, commit_id: String(outcome.commit.commit_id),
    stream_position: Number(outcome.commit.stream_position) };
}

/** Authorize this existing member's new device through its own signed first-leaf allocation. */
export async function admitExistingMemberDevice(committer: JointUserPage, target: JointUserPage, realm: string) {
  await target.page.bringToFront();
  await openAdmission(target, realm);
  const [reply] = await Promise.all([
    target.page.waitForResponse(r => new URL(r.url()).pathname === "/_arkret/self/mls/first-leaves/reconcile"
      && r.request().postDataJSON()?.realm_id === realm && !!r.request().postDataJSON()?.leaf_allocation),
    target.page.locator(".mls-private-admission").getByRole("button", {
      name: "Confirm access to encrypted messages", exact: true,
    }).click(),
  ]);
  expect(reply.ok()).toBeTruthy();
  await committer.page.bringToFront();
  await committer.gotoAppPanel(`/chat/${encodeURIComponent(realm)}`, ".chat-panel");
  await expect(committer.page.locator(".chat-panel.initial-sync-complete")).toBeVisible({ timeout: 120_000 });
  await target.gotoTimelineRealm(realm);
}

export async function acceptPrivateRealmInvitation(committer: JointUserPage, target: JointUserPage, realm: string) {
  return acceptPrivateRealmMembership(committer, target, realm, () => target.acceptInviteFromNotifications(realm));
}

export async function acceptPrivateRealmInviteLink(committer: JointUserPage, target: JointUserPage, realm: string, link: string, strandId?: string) {
  const accepted = await acceptPrivateRealmMembership(committer, target, realm, async () => {
    await target.page.goto("/realms/manage", { waitUntil: "domcontentloaded" });
    await target.dismissPassiveBlockingPrompts();
    const join = target.page.locator(".realm-invite-links");
    await join.getByLabel("Paste invitation link after signing in", { exact: true }).fill(link);
    await join.locator(".realm-invite-link-confirm").click();
  });
  await target.gotoTimelineRealm(realm, { strandId });
  await expect(target.page.locator(".connection-status .status-label")).toHaveText(/^Online(?:$|:)/, { timeout: 90_000 });
  await expect(target.page.locator(".connection-status .sync-cursor")).toContainText("ak:cursor:", { timeout: 90_000 });
  return accepted;
}

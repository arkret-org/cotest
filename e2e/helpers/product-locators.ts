import type { Locator, Page } from "@playwright/test";
import type { AccountId, ActorId } from "./generated/spec-wire-objects";
import { canonicalJson } from "./coland-api/wire-client";

function row(scope: Page | Locator, rowClass: string): Locator {
  if (!/^\.[a-zA-Z0-9_-]+$/.test(rowClass)) throw new Error("one product row class required");
  return scope.locator(rowClass);
}

function pageFor(scope: Page | Locator): Page {
  return "page" in scope ? scope.page() : scope;
}

// The product exposes the full recipient to assistive technology while its
// visible label may be a petname. Select the complete Account, including Station.
export function accountRow(scope: Page | Locator, rowClass: string, account: AccountId): Locator {
  return row(scope, rowClass).filter({
    has: pageFor(scope).getByText(`Principal: ${account.principal_id} · Station: ${account.station_id}`, { exact: true }),
  });
}

export function actorRow(scope: Page | Locator, rowClass: string, actor: ActorId): Locator {
  return row(scope, rowClass).filter({
    has: pageFor(scope).getByText(canonicalJson(actor), { exact: true }),
  });
}

export function ownedAgentAuthorityCard(memberRow: Locator): Locator {
  return memberRow.locator(".event.content-card").filter({
    has: memberRow.page().locator(".owned-agent-authority-refresh"),
  });
}

export function agentMemberRow(scope: Page | Locator, account: AccountId): Locator {
  return row(scope, ".card-detail-agent-row").filter({
    has: pageFor(scope).getByText(`Agent: ${account.principal_id} · Principal: ${account.principal_id} · Station: ${account.station_id}`, { exact: true }),
  });
}

export async function withDiscussionUsersPanel(
  page: Page,
  inspect: (panel: Locator) => Promise<void>,
  click: (control: Locator) => Promise<void> = control => control.click(),
): Promise<void> {
  const panel = page.locator(".discussion-users-panel");
  const toggle = page.locator(".discussion-users-toggle");
  const wasOpen = await panel.isVisible();
  if (!wasOpen) await click(toggle);
  await panel.waitFor({ state: "visible" });
  try {
    await inspect(panel);
  } finally {
    if (!wasOpen && await panel.isVisible()) await click(toggle);
  }
}

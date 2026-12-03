import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { expect, type Page } from "@playwright/test";
import { selectProductOptionByLabel } from "./product-select";
import { assertAuthoritySubmitOutcome } from "./coland-api";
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
  await panel.getByRole("button", { name: action, exact: true }).click();
  const success = key === "publish" ? "Membership accepted" : "Saved to private device storage";
  const saved = panel.getByText(success, { exact: true });
  const refused = panel.getByText(/^Request failed\. Check the Realm/);
  await expect(saved.or(refused), action).toBeVisible({ timeout: 90_000 });
  await expect(saved, action).toBeVisible();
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

async function importAtIssuingStation(station: string, delegation: string) {
  const topologyPath = process.env.COTEST_TOPOLOGY_PATH;
  const custody = process.env.COTEST_PROVISION_CUSTODY_ROOT;
  if (!topologyPath || !custody) throw new Error("Private admission needs the issuing Station operator");
  const topology = JSON.parse(await readFile(topologyPath, "utf8")) as {
    servers: { coland: { public_url: string; control?: {
      kind: string; executable_path?: string; config_path?: string; working_directory?: string;
    } } }[];
  };
  const control = topology.servers.find(server => new URL(server.coland.public_url).origin === new URL(station).origin)?.coland.control;
  if (control?.kind !== "process" || !control.executable_path || !control.config_path) {
    throw new Error("Private admission needs the runner-owned issuing Station process");
  }
  const directory = await mkdtemp(path.join(custody, "join-"));
  try {
    const file = path.join(directory, "delegation.json");
    await writeFile(file, delegation, { flag: "wx", mode: 0o600 });
    const { stdout } = await promisify(execFile)(control.executable_path, [
      "mls-join", "import-delegation", file, "--config", control.config_path, "--no-env-overrides",
    ], { cwd: control.working_directory, encoding: "utf8", windowsHide: true });
    return JSON.stringify(JSON.parse(stdout));
  } finally { await rm(directory, { recursive: true, force: true }); }
}

export async function acceptPrivateRealmInvitation(committer: JointUserPage, target: JointUserPage, realm: string) {
  await openAdmission(target, realm);
  await step(target.page, "prepare_event", "Prepare the next join for private admission", []);
  await target.acceptInviteFromNotifications(realm, true);
  await openAdmission(target, realm);
  const event = await step(target.page, "load_event", "Load the saved signed membership Event", [], "mls-member-event.json");
  await committer.page.goto(`/realms/${realm}/members`, { waitUntil: "domcontentloaded" });
  await committer.dismissPassiveBlockingPrompts();
  await expect(committer.page.locator(".mls-private-admission").getByRole("textbox", { name: "Realm ID", exact: true })).toHaveValue(realm);
  const settings = await step(committer.page, "settings", "Export my committer device and verified group state", [], "mls-reservation-settings.json");
  const reservation = await step(target.page, "sign", "Sign reservation with this device", [event, settings], "mls-join-reservation.json");
  const receipt = await step(committer.page, "issue", "Import reservation and request Station receipt", [event, reservation], "mls-join-admission-receipt.json");
  const delegation = await step(target.page, "delegate", "Sign author compensation delegation", [event, receipt], "mls-private-delegation.json");
  const stationAck = await importAtIssuingStation(committer.serverUrl, delegation);
  const executorAck = await step(committer.page, "custody", "Take executor custody and prepare acknowledgement", [delegation], "mls-executor-ack.json");
  const original = JSON.parse(event);
  const [response] = await Promise.all([
    target.page.waitForResponse(reply => {
      const request = reply.request();
      return request.method() === "POST" && new URL(reply.url()).pathname === "/_arkret/self/events"
        && request.postDataJSON()?.event?.event_id === original.event_id;
    }, { timeout: 90_000 }),
    step(target.page, "publish", "Publish membership with Station and executor acknowledgements", [delegation, stationAck, executorAck]),
  ]);
  const outcome = await response.json();
  assertAuthoritySubmitOutcome(outcome, original, "reserved private membership");
  return { event_id: original.event_id as string, commit_id: String(outcome.commit.commit_id),
    stream_position: Number(outcome.commit.stream_position) };
}

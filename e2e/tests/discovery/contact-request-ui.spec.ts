import { createHash } from "node:crypto";
import { expect, test, type Response } from "../../helpers/arkret-test";
import { canonicalJson, accountActorId, sdkEventDerivedIds } from "../../helpers/coland-api";
import type { ContactOperationResponseBody, ContactRespondRequestBody } from "../../helpers/generated/spec-wire-objects";
import { openRegisteredUserPage, type JointUser } from "../../helpers/users";
import { observeRequestCost } from "../../helpers/request-cost";

function isContactPhase(response: Response, endpoint: string, phase: string): boolean {
  return new URL(response.url()).pathname.endsWith(`/_arkret/self/contacts/${endpoint}`)
    && response.request().method() === "POST" && response.request().postDataJSON()?.phase === phase;
}

async function expectFrozenResponse(prepared: Response, committed: Response, recipient: JointUser) {
  expect(prepared.status()).toBe(200);
  const outcome = await prepared.json() as ContactOperationResponseBody;
  if (outcome.status !== "prepared" || outcome.operation_kind !== "response") {
    throw new Error("The recipient did not prepare its Contact response");
  }
  const prepare = prepared.request().postDataJSON() as Extract<ContactRespondRequestBody, { phase: "prepare" }>;
  const commit = committed.request().postDataJSON() as Extract<ContactRespondRequestBody, { phase: "commit" }>;
  expect(commit).toMatchObject({ phase: "commit", contact_operation_id: prepare.contact_operation_id,
    reservation_handle: outcome.reservation_handle });
  expect(commit.idempotency_key).not.toBe(prepare.idempotency_key);
  expect(await prepared.request().headerValue("Idempotency-Key")).toBe(prepare.idempotency_key);
  expect(await committed.request().headerValue("Idempotency-Key")).toBe(commit.idempotency_key);
  expect(outcome.contact_operation_id).toBe(prepare.contact_operation_id);
  const bytes = Buffer.from(outcome.event_draft.unsigned_event_base64url, "base64url");
  const unsigned = JSON.parse(bytes.toString("utf8"));
  expect(canonicalJson(unsigned)).toBe(bytes.toString("utf8"));
  expect(`sha256:${createHash("sha256").update(bytes).digest("hex")}`).toBe(outcome.event_draft.event_digest);
  const { event_id, producer_proof, unsigned: reducerFields, ...payload } = commit.signed_event;
  expect(reducerFields).toBeUndefined();
  expect(payload, "signing preserves every field of the original prepared Event").toEqual(unsigned);
  expect(event_id).toBe(sdkEventDerivedIds(unsigned).event_id);
  expect(commit.signed_event.actor_id).toEqual(accountActorId(recipient.id));
  expect(commit.signed_event.executed_by).toBeUndefined();
  expect(producer_proof.event_digest).toBe(outcome.event_draft.event_digest);
  expect(producer_proof.verification_method).toBe(`${recipient.did}#${recipient.deviceId}`);
  expect(commit.signed_event.payload).toMatchObject({ peer: prepare.peer, request_event_ref: prepare.request_event_ref });
  expect(committed.status(), "the recipient's original signed commit is accepted").toBe(200);
  const accepted = await committed.json() as ContactOperationResponseBody;
  if (accepted.status !== "accepted" || accepted.operation_kind !== "response") {
    throw new Error("The exact Contact response has no final acceptance receipt");
  }
  expect(accepted.contact_operation_id).toBe(prepare.contact_operation_id);
  const receipt = accepted.normal_response_acceptance_receipt;
  expect(receipt.response_event_ref).toBe(event_id);
  expect(receipt.producer_signer.verification_method).toBe(producer_proof.verification_method);
  expect(receipt.request_receipt.core.request_event_ref).toBe(prepare.request_event_ref);
  expect(receipt.request_receipt.core.peer).toEqual({ kind: "human", account_id: accountActorId(recipient.id).account_id });
  return receipt;
}

for (const coldRecipient of [false, true]) {
test(`cold requester signs a real locator Contact request; recipient=${coldRecipient ? "cold" : "established"} @fully-implemented`, async ({ browser, request }) => {
  test.setTimeout(600_000);
  const stamp = Date.now();
  const flows: Array<Awaited<ReturnType<typeof openRegisteredUserPage>>> = [];
  const transports: Array<{ name: string; cost: ReturnType<typeof observeRequestCost> }> = [];
  try {
    const alice = await openRegisteredUserPage(browser, request, `contact-ui-alice-${stamp}`);
    flows.push(alice);
    transports.push({ name: alice.user.name, cost: observeRequestCost(alice.page.page) });
    const bob = await openRegisteredUserPage(browser, request, `contact-ui-bob-${stamp}`);
    flows.push(bob);
    transports.push({ name: bob.user.name, cost: observeRequestCost(bob.page.page) });
    await bob.page.page.goto("/settings/account");
    await bob.page.page.locator(".settings-invite-locator-refresh").click();
    const locator = bob.page.page.getByRole("textbox", { name: "Invite locator URL", exact: true });
    await expect(locator).toBeVisible({ timeout: 60_000 });
    const address = await locator.inputValue();
    expect(address.includes("#token="), "real locator is available").toBe(true);
    await alice.page.page.goto("/contacts");
    await alice.page.page.reload({ waitUntil: "domcontentloaded" });
    await expect(alice.page.page.locator(".connection-status .status-label")).toHaveText(/^Online(?:$|:)/, { timeout: 90_000 });
    await alice.page.page.locator(".add-contact-button").click();
    const form = alice.page.page.locator(".contact-request-panel");
    const target = form.locator(".contact-target-input input");
    await target.fill(address);
    await form.locator(".contact-message-input textarea").fill("Please coordinate the project artwork with me.");
    const committed = alice.page.page.waitForResponse(response => {
      if (!new URL(response.url()).pathname.endsWith("/_arkret/self/contacts/request") || response.request().method() !== "POST") return false;
      return response.request().postDataJSON()?.phase === "commit";
    }, { timeout: 90_000 });
    await form.locator(".send-contact-request-button").click();
    const requested = await committed;
    expect(requested.status(), "the original signed Contact commit is accepted").toBe(200);
    expect((await requested.json()).status).toBe("accepted");
    await expect(alice.page.page.locator(".add-contact-modal")).toBeHidden({ timeout: 60_000 });
    if (coldRecipient) {
      // Inkson #32: an incoming row must not lose its action during connect.
      await bob.page.page.goto("/contacts");
    } else {
      await bob.page.page.getByRole("link", { name: "Contacts", exact: true }).click();
      await expect(bob.page.page).toHaveURL(url => url.pathname === "/contacts");
      await expect(bob.page.page.locator(".connection-status .status-label")).toHaveText(/^Online(?:$|:)/, { timeout: 90_000 });
    }
    // The cold path acts as soon as the incoming row is available. Waiting
    // for Online here would hide the bootstrap transition reported in #32.
    const incoming = bob.page.page.locator("button.contact-accept");
    await expect(incoming).toHaveCount(1, { timeout: 90_000 });
    const preparedResponse = bob.page.page.waitForResponse(response => isContactPhase(response, "respond", "prepare"), { timeout: 60_000 });
    const committedResponse = bob.page.page.waitForResponse(response => isContactPhase(response, "respond", "commit"), { timeout: 90_000 })
      .then(response => ({ response }), error => ({ error }));
    await incoming.click();
    const prepared = await preparedResponse;
    expect(prepared.status()).toBe(200);
    expect(await prepared.json()).toMatchObject({ status: "prepared", operation_kind: "response" });
    const completion = await committedResponse;
    if ("error" in completion) throw completion.error;
    const receipt = await expectFrozenResponse(prepared, completion.response, bob.user);
    expect(receipt.request_receipt.core).toEqual((await requested.json()).request_acceptance_receipt.core);
    await expect(bob.page.page.locator(".connection-status .status-label")).toHaveText(/^Online(?:$|:)/, { timeout: 90_000 });
    await expect(bob.page.page.locator("button.contact-message")).toHaveCount(1, { timeout: 90_000 });
    await alice.page.page.reload({ waitUntil: "domcontentloaded" });
    await expect(alice.page.page.locator("button.contact-message")).toHaveCount(1, { timeout: 90_000 });
  } finally {
    for (const transport of transports) {
      await test.info().attach(`browser-transport-${transport.name}`, {
        body: JSON.stringify(await transport.cost.snapshot()), contentType: "application/json",
      });
      transport.cost.dispose();
    }
    for (const flow of flows) await test.info().attach(`browser-locks-${flow.user.name}`, {
      body: JSON.stringify(await flow.page.page.evaluate(() => navigator.locks.query())),
      contentType: "application/json",
    });
    await Promise.all(flows.map(flow => flow.page.close()));
  }
});
}

test("Contact address instructions advertise only supported inputs @fully-implemented", async ({ browser, request }) => {
  test.setTimeout(300_000);
  const flow = await openRegisteredUserPage(browser, request, `contact-address-hint-${Date.now()}`);
  try {
    await flow.page.page.goto("/contacts");
    await flow.page.page.locator(".add-contact-button").click();
    const form = flow.page.page.locator(".contact-request-panel");
    await expect(form).toContainText(/invite link.*complete account/i);
    await expect(form.locator(".contact-target-input input")).not.toHaveAttribute("placeholder", /alice:|handle/i);
  } finally { await flow.page.close(); }
});


test("Contacts page and sidebar share the shell's in-flight list and fresh result @fully-implemented", async ({ browser, request }, testInfo) => {
  test.setTimeout(300_000);
  const flow = await openRegisteredUserPage(browser, request, "contact-owner");
  const page = flow.page.page;
  const cost = observeRequestCost(page);
  const list = (url: URL) => url.pathname === "/_arkret/self/contacts";
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  let reads = 0;
  await page.route(list, async route => {
    if (route.request().method() === "GET") {
      reads++;
      await held;
    }
    await route.continue();
  });
  try {
    await page.goto("/settings/account", { waitUntil: "domcontentloaded" });
    await expect.poll(() => reads, { timeout: 90_000 }).toBe(1);
    const document = await page.evaluateHandle(() => window.document);
    const contacts = page.getByRole("link", { name: "Contacts", exact: true });
    await contacts.click();
    await expect(page.locator(".contacts-list-pane")).toBeVisible();
    expect(reads, "mounting Contacts coalesces with the outstanding shell read").toBe(1);

    const loaded = page.waitForResponse(response => list(new URL(response.url()))
      && response.request().method() === "GET" && response.ok());
    release();
    await (await loaded).finished();
    const fresh = performance.now();
    await page.locator(".rail-realms").click();
    await expect(page).not.toHaveURL(url => url.pathname === "/contacts");
    await contacts.click();
    await expect(page.locator(".contacts-list-pane")).toBeVisible();
    await page.evaluate(() => new Promise<void>(done => requestAnimationFrame(() => requestAnimationFrame(() => done()))));
    expect(performance.now() - fresh, "remount fits inside the 15 s polling interval").toBeLessThan(15_000);
    expect(reads, "remount reuses the completed list").toBe(1);
    expect(await document.evaluate(value => value === window.document)).toBe(true);
    await document.dispose();
    const reread = page.waitForResponse(response => list(new URL(response.url()))
      && response.request().method() === "GET" && response.ok());
    await page.locator(".contacts-refresh-button").click();
    await (await reread).finished();
    expect(reads, "explicit refresh reads the server again").toBe(2);
  } finally {
    release();
    await testInfo.attach("contact-owner-browser-cost", {
      body: JSON.stringify(await cost.snapshot()), contentType: "application/json",
    });
    cost.dispose();
    await flow.page.close();
  }
});

test("NET-05 Contacts backs off after transport failures and resumes its foreground interval", async ({ browser, request }, testInfo) => {
  test.setTimeout(360_000);
  const flow = await openRegisteredUserPage(browser, request, "contacts-backoff");
  const page = flow.page.page;
  const contactList = (url: URL) => url.pathname === "/_arkret/self/contacts";
  const starts: number[] = [];
  try {
    await page.route(contactList, async route => {
      if (route.request().method() !== "GET") return route.continue();
      starts.push(performance.now());
      if (starts.length <= 3) return route.abort("connectionfailed");
      return route.continue();
    });
    await page.bringToFront();
    const recovered = page.waitForResponse(response => starts.length === 4 && contactList(new URL(response.url()))
      && response.request().method() === "GET" && response.ok(), { timeout: 300_000 });
    await Promise.all([
      recovered,
      page.goto("/contacts", { waitUntil: "domcontentloaded" }),
    ]);
    expect(starts).toHaveLength(4);
    await expect.poll(() => starts.length, { timeout: 30_000 }).toBe(5);
    const intervals = starts.slice(1).map((start, index) => start - starts[index]);
    for (const [index, minimum] of [30_000, 60_000, 120_000, 15_000].entries()) {
      expect(intervals[index]).toBeGreaterThanOrEqual(minimum - 100);
      expect(intervals[index]).toBeLessThan(minimum + 15_000);
    }
  } finally {
    await testInfo.attach("contact-list-backoff", { contentType: "application/json",
      body: JSON.stringify({ attempt_count: starts.length,
        intervals_ms: starts.slice(1).map((start, index) => Math.round(start - starts[index])) }) });
    await flow.page.close();
  }
});

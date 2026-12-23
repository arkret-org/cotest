import assert from "node:assert/strict";
import { test } from "node:test";
import { chromium } from "@playwright/test";
import { allowDirectChatReplies, observeDirectReplyWrites } from "../helpers/direct-replies.ts";

// Exercise only the observer against an isolated control. No Station or
// product sessions participate in these request-order tests.
async function exercise({ early, duplicate = false }) {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    const payload = {
      agent_id: "agent",
      target_scope: { kind: "strand", realm_id: "realm", strand_id: "chat" },
      expected_server_revision: "0",
      selection: { message_creation_allowed: true },
    };
    const event = {
      kind: "ak.agent.participation.set", actor_id: { kind: "account" },
      scope_ref: { kind: "realm", realm_id: "realm" },
      event_id: "event", producer_proof: {}, payload,
    };
    let writes = 0;
    await page.route("**/*", route => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/_arkret/self/actor-private-events") {
        writes++;
        return route.fulfill({ json: { event_kind: event.kind, accepted_event_id: event.event_id, revision: "1" } });
      }
      if (path === "/_arkret/self/agents/agent/participation") {
        return route.fulfill({ json: {
          agent_id: "agent",
          participation_entries: writes ? [{ target_scope: payload.target_scope, selection: payload.selection, revision: "1" }] : [],
        } });
      }
      return route.fulfill({ contentType: "text/html", body: `
        <div class="direct-structure"><div class="direct-agent-reply-preference">
          <button>Allow Agent replies in this Chat</button><p role="status"></p>
        </div></div>
        <script>
          const read = async () => (await fetch("/_arkret/self/agents/agent/participation")).json();
          window.enable = async () => (await fetch("/_arkret/self/actor-private-events", {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(${JSON.stringify(event)}),
          })).json();
          document.querySelector("button").onclick = async () => {
            if (!(await read()).participation_entries.length || ${duplicate}) {
              await window.enable();
              await read();
            }
            document.querySelector("p").textContent = "Reply preference saved for this Chat";
          };
        </script>` });
    });
    await page.goto("https://fixture.invalid/");
    const observed = observeDirectReplyWrites(page);
    if (early) {
      await page.evaluate(() => window.enable());
      await page.reload();
    }
    const result = allowDirectChatReplies(page, "agent", "realm", "chat", observed);
    if (duplicate) {
      await assert.rejects(result, /one signed preference write/);
      assert.equal(writes, 2);
    } else {
      assert.deepEqual(await result, payload);
      assert.equal(writes, 1);
    }
  } finally {
    await browser.close();
  }
}

test("main Chat reads the accepted preference on a repeat click", () => exercise({ early: true }));
test("new Chat writes after the initial read and validates its readback", () => exercise({ early: false }));
test("a second write on the same Chat fails the idempotence check", () => exercise({ early: true, duplicate: true }));

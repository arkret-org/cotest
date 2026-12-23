import assert from "node:assert/strict";
import { before, after, test } from "node:test";
import { createServer } from "node:http";
import { readOutboundVaults, writeOutboundVaultFault } from "../helpers/outbound-vault.ts";
import { chromium } from "@playwright/test";

let browser, server, origin;
before(async () => {
  server = createServer((_, response) => response.end("<!doctype html><title>Vault fixture</title>"));
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch();
});
after(async () => {
  await browser?.close();
  await new Promise(resolve => server?.close(resolve));
});

async function withVault(paged, run) {
  const context = await browser.newContext();
  try {
    const page = await context.newPage();
    await page.goto(origin);
    await page.evaluate(async paged => {
      const open = indexedDB.open("inkson.secret.inkson", 1);
      open.onupgradeneeded = () => {
        open.result.createObjectStore("entries"); open.result.createObjectStore("wrapping_keys");
      };
      const db = await new Promise((resolve, reject) => {
        open.onsuccess = () => resolve(open.result); open.onerror = () => reject(open.error);
      });
      const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      const name = "inkson.outbound.v1::fixture.standard";
      const state = { commit_position: 42, items: Array.from({ length: 9 }, (_, index) => ({ id: index })),
        creator_bootstrap_records: [{ disposition: { state: "ready" }, intent: { effective_scope: { realm_id: "fixture" } } }] };
      const records = [];
      const encode = async (name, value) => {
        const bytes = new TextEncoder().encode(JSON.stringify(value));
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes));
        records.push({ name, iv, ct });
        return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), value => value.toString(16).padStart(2, "0")).join("");
      };
      if (paged) {
        const metadata = await encode(`${name}.metadata`, { ...state, items: [], commit_position: 0 });
        const pages = [await encode(`${name}.page.0`, state.items.slice(0, 8)), await encode(`${name}.page.1`, state.items.slice(8))];
        await encode(name, { pages, metadata, commit_position: 42 });
      } else await encode(name, state);
      await new Promise((resolve, reject) => {
        const tx = db.transaction(["entries", "wrapping_keys"], "readwrite");
        tx.objectStore("wrapping_keys").put(key, "primary");
        for (const { name, iv, ct } of records) tx.objectStore("entries").put({ iv, ct }, name);
        tx.oncomplete = resolve; tx.onabort = () => reject(tx.error);
      });
      db.close();
    }, paged);
    await run(page);
  } finally { await context.close(); }
}

test("single record diagnostics retain their exact state", () => withVault(false, async page => {
  const [vault] = await readOutboundVaults(page);
  assert.equal(vault.paged, false); assert.equal(vault.state.commit_position, 42);
  assert.equal(vault.state.creator_bootstrap_records[0].disposition.state, "ready"); assert.equal(vault.state.items.length, 9);
}));

test("paged faults preserve verified metadata, all pages and root position", () => withVault(true, async page => {
  const [vault] = await readOutboundVaults(page, true);
  assert.equal(vault.baseline.length, 4); assert.equal(vault.state.items.length, 9);
  vault.state.creator_bootstrap_records[0].disposition.state = "quarantined";
  vault.state.items[8].id = 99;
  await writeOutboundVaultFault(page, vault);
  const [changed] = await readOutboundVaults(page);
  assert.equal(changed.state.creator_bootstrap_records[0].disposition.state, "quarantined");
  assert.equal(changed.state.items[8].id, 99); assert.equal(changed.state.commit_position, 42);
}));

test("a changed encrypted baseline cannot be overwritten by a fault", () => withVault(true, async page => {
  const [vault] = await readOutboundVaults(page, true);
  vault.state.creator_bootstrap_records[0].disposition.state = "newer";
  await writeOutboundVaultFault(page, vault);
  vault.state.creator_bootstrap_records[0].disposition.state = "stale";
  await assert.rejects(writeOutboundVaultFault(page, vault), /vault changed/);
  assert.equal((await readOutboundVaults(page))[0].state.creator_bootstrap_records[0].disposition.state, "newer");
}));

test("a missing committed page fails closed", () => withVault(true, async page => {
  await page.evaluate(() => new Promise((resolve, reject) => {
    const open = indexedDB.open("inkson.secret.inkson", 1);
    open.onsuccess = () => {
      const db = open.result, tx = db.transaction("entries", "readwrite");
      tx.objectStore("entries").delete("inkson.outbound.v1::fixture.standard.page.1");
      tx.oncomplete = () => { db.close(); resolve(); }; tx.onabort = () => reject(tx.error);
    };
  }));
  await assert.rejects(readOutboundVaults(page), /committed outbound page is missing/);
}));

test("valid AEAD bytes with a different root digest fail closed", () => withVault(true, async page => {
  await page.evaluate(async () => {
    const read = request => new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error);
    });
    const db = await read(indexedDB.open("inkson.secret.inkson", 1));
    const key = await read(db.transaction("wrapping_keys", "readonly").objectStore("wrapping_keys").get("primary"));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode('[{"id":999}]')));
    await new Promise((resolve, reject) => {
      const tx = db.transaction("entries", "readwrite");
      tx.objectStore("entries").put({ iv, ct }, "inkson.outbound.v1::fixture.standard.page.1");
      tx.oncomplete = resolve; tx.onabort = () => reject(tx.error);
    });
    db.close();
  });
  await assert.rejects(readOutboundVaults(page), /page differs from committed root/);
}));

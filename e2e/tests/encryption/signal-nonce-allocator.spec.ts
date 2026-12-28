import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

// Execute the exact production inline module in real browser tabs. This tests
// Web Locks/storage, not native Station authority or the complete UI journey.
const rust = readFileSync(new URL("../../../../inkson/src/signal.rs", import.meta.url), "utf8");
const inline = [...rust.matchAll(/inline_js = r#"([\s\S]*?)"#/g)]
  .map((match) => match[1])
  .find((source) => source.includes("export async function reserveSignalSequenceBlock"));
if (!inline) throw new Error("production Signal counter module is missing");
const sourceDigest = createHash("sha256").update(inline).digest("hex");
const origin = "http://localhost:47991";

declare global {
  interface Window {
    reserveSignalCounter: (
      key: string, block: bigint, minimum: bigint, allowMissing: boolean,
    ) => Promise<string>;
  }
}

async function install(page: Page): Promise<void> {
  await page.route(`${origin}/**`, (route) => route.fulfill({ contentType: "text/html", body: "<!doctype html><title>Signal counter backend</title>" }));
  await page.goto(origin);
  await loadModule(page);
}

async function loadModule(page: Page): Promise<void> {
  await page.evaluate(async (source) => {
    const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
    const module = await import(url);
    window.reserveSignalCounter = module.reserveSignalSequenceBlock;
    URL.revokeObjectURL(url);
  }, inline!);
}

test.beforeEach(() => {
  test.info().annotations.push({ type: "production-js-sha256", description: sourceDigest });
});

test("two real tabs reserve disjoint nonces and reload continues the committed high-water", async ({ context }) => {
  const first = await context.newPage();
  const second = await context.newPage();
  await Promise.all([install(first), install(second)]);
  const key = "inkson.signal_sequence.v1.fixture.nonce:shared";
  const reserve = (page: Page) => page.evaluate(async (key) => Promise.all(
    Array.from({ length: 24 }, () => window.reserveSignalCounter(key, 1n, 0n, true)),
  ), key);
  const allocated = (await Promise.all([reserve(first), reserve(second)])).flat().map(Number).sort((a, b) => a - b);
  expect(allocated).toEqual(Array.from({ length: 48 }, (_, index) => index));
  await first.reload();
  await loadModule(first);
  expect(await first.evaluate((key) => window.reserveSignalCounter(key, 1n, 48n, false), key)).toBe("48");
});

test("missing, rolled-back, corrupt and exhausted allocators fail closed", async ({ page }) => {
  await install(page);
  const outcomes = await page.evaluate(async () => {
    const key = "inkson.signal_sequence.v1.fixture.nonce:lost";
    const reserve = (minimum: bigint) => window.reserveSignalCounter(key, 1n, minimum, false);
    const failures: string[] = [];
    try { await reserve(1n); failures.push("accepted"); }
    catch (error) { failures.push(String(error)); }
    await window.reserveSignalCounter(key, 1n, 0n, true);
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const open = indexedDB.open("inkson.signal_sequence.v1", 1);
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
    try {
      for (const [encoded, minimum] of [["1", 2n], ["-1", 0n], ["01", 0n], ["18446744073709551615", 0n], ["0", 0n]] as const) {
        await new Promise<void>((resolve, reject) => {
          const tx = db.transaction("counters", "readwrite");
          tx.oncomplete = () => resolve();
          tx.onabort = () => reject(tx.error);
          tx.objectStore("counters").put(encoded, key);
        });
        try { await reserve(minimum); failures.push("accepted"); }
        catch (error) { failures.push(String(error)); }
      }
    } finally {
      db.close();
    }
    return failures;
  });
  expect(outcomes[0]).toContain("missing");
  expect(outcomes[1]).toContain("rolled back");
  expect(outcomes[2]).toContain("corrupt");
  expect(outcomes[3]).toContain("corrupt");
  expect(outcomes[4]).toContain("exhausted");
  expect(outcomes[5]).toContain("corrupt");
});

test("endpoint nonce domains remain independent of business sequence domains", async ({ page }) => {
  await install(page);
  const values = await page.evaluate(async () => {
    const reserve = window.reserveSignalCounter;
    const prefix = "inkson.signal_sequence.v1.fixture.";
    return [
      await reserve(`${prefix}nonce:phone`, 1n, 0n, true),
      await reserve(`${prefix}nonce:laptop`, 1n, 0n, true),
      await reserve(`${prefix}business`, 256n, 1n, true),
      await reserve(`${prefix}nonce:phone`, 1n, 1n, false),
      await reserve(`${prefix}business`, 256n, 1n, true),
    ];
  });
  expect(values).toEqual(["0", "0", "1", "1", "257"]);
});

test("the shared counter commits before use and cannot fall back after losing either store", async ({ page }) => {
  await install(page);
  const result = await page.evaluate(async () => {
    const key = "inkson.signal_sequence.v1.fixture.nonce:durable";
    const reserve = () => window.reserveSignalCounter(key, 1n, 0n, true);
    const first = await reserve();
    const fence = localStorage.getItem(key);
    if (!fence) throw new Error("counter fence is missing");
    const failure = async (operation: () => Promise<string>) => {
      try { await operation(); return "accepted"; }
      catch (error) { return String(error); }
    };

    // Fail the transaction after issuing its write: put success alone never
    // authorizes a caller to consume the uncommitted sequence number.
    const original = IDBObjectStore.prototype.put;
    let abort;
    try {
      IDBObjectStore.prototype.put = function (value: unknown, id?: IDBValidKey) {
        const write = original.call(this, value, id);
        if (id === key) write.onsuccess = () => this.transaction.abort();
        return write;
      };
      abort = await failure(reserve);
    } finally {
      IDBObjectStore.prototype.put = original;
    }
    const second = await reserve();
    const rollback = await failure(() => window.reserveSignalCounter(key, 1n, 3n, false));
    localStorage.removeItem(key);
    const missingFence = await failure(reserve);
    localStorage.setItem(key, fence);
    const third = await reserve();
    await new Promise<void>((resolve, reject) => {
      const deletion = indexedDB.deleteDatabase("inkson.signal_sequence.v1");
      deletion.onsuccess = () => resolve();
      deletion.onerror = () => reject(deletion.error);
      deletion.onblocked = () => reject(new Error("counter connection retained after commit"));
    });
    const missingDatabase = await failure(reserve);
    return { first, abort, second, rollback, missingFence, third, missingDatabase };
  });
  expect(result.first).toBe("0");
  expect(result.abort).toMatch(/abort/i);
  expect(result.second).toBe("1");
  expect(result.rollback).toContain("rolled back");
  expect(result.missingFence).toContain("fence is missing");
  expect(result.third).toBe("2");
  expect(result.missingDatabase).toContain("missing");
});

test("a damaged fence cannot authorize allocation or overwrite a committed counter", async ({ page }) => {
  await install(page);
  const result = await page.evaluate(async () => {
    const key = "inkson.signal_sequence.v1.fixture.nonce:fence";
    const reserve = () => window.reserveSignalCounter(key, 1n, 0n, true);
    await reserve();
    const fence = localStorage.getItem(key);
    if (fence !== "indexeddb:v1") throw new Error("missing v1 counter fence");
    localStorage.setItem(key, "damaged");
    let refusal = "accepted";
    try { await reserve(); }
    catch (error) { refusal = String(error); }
    const retained = localStorage.getItem(key);
    localStorage.setItem(key, fence);
    return { refusal, retained, next: await reserve() };
  });
  expect(result.refusal).toContain("corrupt");
  expect(result.retained).toBe("damaged");
  expect(result.next).toBe("1");
});

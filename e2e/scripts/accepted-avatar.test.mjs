import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { after, before, test } from "node:test";
import { chromium } from "@playwright/test";
import { expectAcceptedAvatar } from "../helpers/accepted-avatar.ts";

let browser;
before(async () => { browser = await chromium.launch(); });
after(async () => { await browser?.close(); });

function blobRef(data) {
  const digest = createHash("sha256").update(Buffer.from(data, "base64")).digest();
  return "ak:blob:" + Buffer.concat([Buffer.of(1), digest]).toString("base64url");
}

async function fixture(t) {
  const page = await browser.newPage({ viewport: { width: 320, height: 240 } });
  t.after(() => page.close());
  await page.route("https://avatar.test/", route => route.fulfill({
    contentType: "text/html",
    body: '<div style="height:1800px"></div><img width="36" height="36" alt="Avatar">',
  }));
  await page.goto("https://avatar.test/");
  const image = page.getByRole("img", { includeHidden: true });
  const data = await image.evaluate(async img => {
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 512;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "navy";
    ctx.fillRect(0, 0, 512, 512);
    const original = canvas.toDataURL("image/jpeg");
    img.src = URL.createObjectURL(await (await fetch(original)).blob());
    await img.decode();
    ctx.fillStyle = "orange";
    ctx.fillRect(0, 0, 512, 512);
    img.dataset.other = canvas.toDataURL("image/jpeg");
    return original.split(",")[1];
  });
  return { image, blob: blobRef(data) };
}

test("scrolling a replaced avatar re-resolves and verifies the visible successor", async t => {
  const { image, blob } = await fixture(t);
  await image.evaluate(img => {
    const successor = img.cloneNode();
    successor.dataset.replaced = "yes";
    img.src = img.dataset.other;
    img.scrollIntoView = () => img.replaceWith(successor);
  });
  await expectAcceptedAvatar(image, blob, 3_000);
  assert.equal(await image.getAttribute("data-replaced"), "yes");
  assert.ok(await image.evaluate(img => img.getBoundingClientRect().bottom <= innerHeight));
});

test("decoding a detached accepted image cannot approve a different visible upload", async t => {
  const { image, blob } = await fixture(t);
  await image.evaluate(img => {
    const decode = img.decode.bind(img);
    img.decode = async () => {
      await decode();
      const other = img.cloneNode();
      other.src = img.dataset.other;
      img.replaceWith(other);
    };
  });
  await assert.rejects(expectAcceptedAvatar(image, blob, 800), /different upload/);
});

test("hidden or generated images cannot stand in for the rendered accepted avatar", async t => {
  const { image, blob } = await fixture(t);
  await image.evaluate(img => { img.style.opacity = "0"; });
  await assert.rejects(expectAcceptedAvatar(image, blob, 400), /image not visible/);
  await image.evaluate(img => { img.style.opacity = "1"; img.className = "generated-avatar"; });
  await assert.rejects(expectAcceptedAvatar(image, blob, 400), /generated fallback/);
});

test("even matching bytes must be the required JPEG crop", async t => {
  const { image } = await fixture(t);
  for (const [size, type, error] of [[511, "image/jpeg", /crop not loaded/], [512, "image/png", /invalid JPEG/]]) {
    const data = await image.evaluate(async (img, { size, type }) => {
      const canvas = document.createElement("canvas");
      canvas.width = canvas.height = size;
      img.src = canvas.toDataURL(type);
      await img.decode();
      return img.src.split(",")[1];
    }, { size, type });
    await assert.rejects(expectAcceptedAvatar(image, blobRef(data), 500), error);
  }
});

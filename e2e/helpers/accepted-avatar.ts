import { expect, type Locator } from "@playwright/test";

// Inkson crops to a 512px JPEG. Object URLs are local to the browser session.
// Coland's upload receipt identifies the bytes by SHA-256 (suite byte 0x01).
export async function expectAcceptedAvatar(image: Locator, blobRef: string, timeout = 60_000) {
  expect(blobRef).toMatch(/^ak:blob:[A-Za-z0-9_-]{44}$/);
  const token = Buffer.from(blobRef.slice("ak:blob:".length), "base64url");
  expect(token[0]).toBe(1);
  const expectedDigest = token.subarray(1).toString("base64");
  // A projection refresh can replace the image between locator calls. Each
  // poll scrolls, decodes and verifies the same node, then checks it again.
  await expect.poll(() => image.evaluateAll(async (nodes, expected) => {
    const img = nodes[0];
    if (nodes.length !== 1 || !(img instanceof HTMLImageElement) || img.closest(".generated-avatar")) {
      return "missing image or generated fallback";
    }
    img.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    const visible = () => {
      if (!img.isConnected || img.closest(".generated-avatar")
          || !img.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
      const rect = img.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0 && rect.bottom > 0 && rect.right > 0
        && rect.top < innerHeight && rect.left < innerWidth;
    };
    if (!visible()) return "image not visible";
    const source = img.currentSrc;
    if (!img.complete || img.naturalWidth !== 512 || img.naturalHeight !== 512) return "crop not loaded";
    if (!source.startsWith("blob:") && !source.startsWith("data:image/")) return "unexpected source";
    try {
      await img.decode();
      const response = await fetch(source);
      if (!response.ok) return "unavailable image";
      const bytes = new Uint8Array(await response.arrayBuffer());
      if (bytes[0] !== 0xff || bytes[1] !== 0xd8 || bytes[2] !== 0xff) return "invalid JPEG";
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
      if (btoa(String.fromCharCode(...digest)) !== expected) return "different upload";
      return visible() && img.currentSrc === source ? "accepted avatar" : "image replaced";
    } catch {
      return "image failed to decode or was revoked";
    }
  }, expectedDigest), { timeout }).toBe("accepted avatar");
  await expect(image).toBeVisible({ timeout });
}

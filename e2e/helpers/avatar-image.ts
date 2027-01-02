import { expect, type Locator } from "@playwright/test";

// Object URLs belong to one document. Compare decoded local image resources
// by content across devices without exposing image bytes in assertions.
export async function expectAvatarImage(image: Locator, expectedDigest?: string): Promise<string> {
  let digest = "";
  await expect.poll(async () => {
    digest = await image.evaluate(async node => {
      if (!(node instanceof HTMLImageElement) || !node.complete || !node.naturalWidth || !node.naturalHeight) return "";
      const src = node.currentSrc;
      if (!src.startsWith("data:image/") && !(src.startsWith("blob:") && new URL(src).origin === location.origin)) return "";
      try {
        const bytes = await (await fetch(src)).arrayBuffer();
        const hash = await crypto.subtle.digest("SHA-256", bytes);
        if (!node.isConnected || node.currentSrc !== src) return "";
        return Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, "0")).join("");
      } catch {
        return "";
      }
    }, undefined, { timeout: 2_000 }).catch(() => "");
    return expectedDigest ? digest === expectedDigest : digest.length === 64;
  }, { timeout: 120_000, message: "decoded local avatar with matching content" }).toBe(true);
  return digest;
}

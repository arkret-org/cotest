import { expect, type Page } from "@playwright/test";

// Match public receipt digests to the other browser's receiver evidence only
// on failure. Keep just stage counts, never packets, leases or identifiers.
export function observeCallSignals(page: Page, realmId: string) {
  const accepted = new Set<string>();
  let refused = 0;
  page.on("response", async reply => {
    if (reply.request().method() !== "POST" || new URL(reply.url()).pathname !== "/_arkret/self/signals") return;
    const batch = await reply.json().catch(() => null);
    if (!Array.isArray(batch?.outcomes)) return;
    for (const receipt of batch.outcomes) {
      const scope = receipt?.scope_ref;
      if (scope?.kind !== "call" || scope.parent_scope?.realm_id !== realmId) continue;
      if (receipt.accepted === false) refused++;
      if (receipt.accepted === true && /^sha256:[0-9a-f]{64}$/.test(receipt.envelope_digest)) {
        accepted.add(receipt.envelope_digest);
      }
    }
  });
  return async (peer: Page) => {
    const received = await peer.evaluate(digests => {
      const read = (window as unknown as { __inkson_signal_receiver_evidence?: (mode: string) => string })
        .__inkson_signal_receiver_evidence;
      if (!read) return null;
      const rows = JSON.parse(read("read")).filter((row: { envelope_digest: string }) => digests.includes(row.envelope_digest));
      const stages = ["frame_received", "admitted", "expired", "stale_sequence", "rejected"];
      const gates = ["outer_admission", "sender_revocation", "restore_mls_session", "winning_group_state",
        "sender_leaf", "envelope_open", "plaintext_admission", "nonce_replay"];
      return [...stages, ...gates].flatMap(label => {
        const count = rows.filter((row: { receive_stage: string; rejected_at?: string }) =>
          row.receive_stage === label || row.rejected_at === label).length;
        return count ? [{ label, count }] : [];
      });
    }, [...accepted]).catch(() => null);
    return { accepted: accepted.size, refused, received };
  };
}

// Match only known UI states. Error details can contain account IDs, device
// labels, a network response or a credential-bearing endpoint URL.
export async function callDiagnostics(page: Page) {
  const statuses = ["placing call", "awaiting answer", "answering", "no answer", "connected",
    "confirm recording", "capture cancelled", "capture permission pending", "capture Stop pending",
    "capture permission stopped", "local media stopped", "media connection failed", "left call"];
  const errors = ["call create failed", "active account is unavailable", "accepted invitation context",
    "Call roster is unavailable", "Call state is unavailable", "Call roster or focus does not match",
    "Call roster changed", "No current media lease", "Call leg is no longer authorized",
    "Media lease does not cover", "focus_unavailable_for_client", "participant_binding_invalid",
    "e2ee_key_source_unauthorised", "mls_governance_binding_stale", "different member generation",
    "media route evaluation failed", "No peer leg was admitted", "Capture needs the current device lease",
    "Capture requires a complete trusted current", "No current Grant", "capability_denied",
    "failed_precondition", "temporarily_unavailable", "Call group", "ICE", "MLS", "signal"];
  async function classify(selector: string, labels: string[]) {
    const text = (await page.locator(selector).allTextContents()).join(" ");
    return text ? labels.find(label => text.includes(label)) ?? "other" : null;
  }
  return {
    status: await classify(".call-status", statuses),
    error: await classify(".call-error", errors),
    incoming: await page.locator(".call-incoming-banner").isVisible(),
    active: await page.locator(".call-active-panel").isVisible(),
    ended: await page.locator(".call-ended-panel").isVisible(),
    media: await peerMedia(page).catch(() => undefined),
  };
}

// Observe Chromium's existing PeerConnection without replacing the browser's
// constructor, SDP, ICE or tracks. Return counters only, never peer addresses.
export async function peerMedia(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  const group = "call-media";
  try {
    const { result: prototype } = await cdp.send("Runtime.evaluate", {
      expression: "RTCPeerConnection.prototype", objectGroup: group,
    });
    const { objects } = await cdp.send("Runtime.queryObjects", {
      prototypeObjectId: prototype.objectId!, objectGroup: group,
    });
    const { result, exceptionDetails } = await cdp.send("Runtime.callFunctionOn", {
      objectId: objects.objectId!, returnByValue: true, awaitPromise: true,
      functionDeclaration: String(async function (this: RTCPeerConnection[]) {
        const calls = this.filter(peer => peer.connectionState === "connected");
        if (calls.length !== 1) return { connected: calls.length };
        const peer = calls[0]!;
        const stats = await peer.getStats();
        let receivedAudio = 0;
        let decodedFrames = 0;
        stats.forEach(report => {
          if (report.type !== "inbound-rtp") return;
          if (report.kind === "audio") receivedAudio += report.packetsReceived ?? 0;
          if (report.kind === "video") decodedFrames += report.framesDecoded ?? 0;
        });
        const mic = peer.getSenders().find(sender => sender.track?.kind === "audio")?.track;
        return { connected: 1, receivedAudio, decodedFrames,
          micEnabled: mic?.readyState === "live" ? mic.enabled : null };
      }),
    });
    if (exceptionDetails) throw new Error("Unable to observe the browser's active WebRTC connection");
    return result.value as { connected: number; receivedAudio?: number; decodedFrames?: number; micEnabled?: boolean | null };
  } finally {
    await cdp.detach();
  }
}

export async function expectRemoteMedia(page: Page) {
  const host = page.locator(".call-remote-media");
  await expect(host.locator("video")).toBeVisible({ timeout: 60_000 });
  await expect(host.locator("audio")).toHaveCount(1);
  await expect.poll(() => host.locator("audio").evaluate((audio: HTMLAudioElement) =>
    !audio.paused && !audio.muted && audio.currentTime > 0
  ), { timeout: 30_000 }).toBe(true);
  await expect.poll(() => host.locator("video").evaluate((video: HTMLVideoElement) =>
    !video.paused && video.videoWidth > 0 && video.videoHeight > 0 && video.currentTime > 0
  ), { timeout: 30_000 }).toBe(true);
  const before = await peerMedia(page);
  await expect.poll(async () => {
    const after = await peerMedia(page);
    return after.connected === 1 && after.micEnabled === true
      && (after.receivedAudio ?? 0) > (before.receivedAudio ?? 0)
      && (after.decodedFrames ?? 0) > (before.decodedFrames ?? 0);
  }, { timeout: 30_000, message: "Incoming audio packets and decoded video must both advance" }).toBe(true);
}

import type { APIResponse } from "@playwright/test";
import { wireErrCode } from "./coland-api/request";

export function isPendingSnapshotHead(status: number, body: unknown): boolean {
  if (status !== 503 || !body || typeof body !== "object") return false;
  const problem = body as Record<string, unknown>;
  return problem.status === status && typeof problem.title === "string"
    && wireErrCode(problem) === "temporarily_unavailable"
    && problem.reason_code === "realm_state_snapshot_unavailable"
    && problem.recovery_class === "retry_exact_backoff";
}

// Current /head reads can await native member-cut convergence. Exact historical
// reads and denied/malformed responses must never enter this readiness loop.
export async function readCurrentSnapshot<T>(
  read: (remainingMs: number) => Promise<Pick<APIResponse, "status" | "json" | "headers">>,
  accept: (body: unknown) => Promise<T>,
  { timeoutMs = 90_000, retryDelayMs = 500 } = {},
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const response = await read(Math.max(1, deadline - Date.now()));
    const body: unknown = await response.json();
    const status = response.status();
    if (status === 200) return await accept(body);
    const code = wireErrCode(body);
    if (isPendingSnapshotHead(status, body)) {
      const hint = response.headers()["retry-after"];
      const delay = hint === undefined ? retryDelayMs : Math.max(retryDelayMs,
        /^\d+$/.test(hint) ? Number(hint) * 1000 : Date.parse(hint) - Date.now());
      if (delay < deadline - Date.now()) {
        await new Promise(resolve => setTimeout(resolve, delay));
        if (Date.now() < deadline) continue;
      }
    }
    const safeCode = code && /^[a-z][a-z0-9_]{0,79}$/.test(code) ? code : "unregistered";
    throw new Error(`Current Snapshot read failed: HTTP ${status}; code=${safeCode}`);
  }
}

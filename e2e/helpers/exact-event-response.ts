import type { Response } from "@playwright/test";
import { wireErrCode } from "./coland-api/request.ts";

// Observe one UI intent. Only the client may replay it, inside the caller's
// existing deadline. Never include signed bytes or proofs in diagnostics.
export function exactEventResponse() {
  // Ordinary self Events use canonical_hash. Only aggregate branches
  // such as MLS Add require a separate Idempotency-Key.
  let original: Buffer | undefined;
  const proofs = new Set<string>();
  return async (response: Response): Promise<boolean> => {
    const request = response.request();
    const body = request.postDataBuffer();
    const { dpop } = request.headers();
    if (!body?.length || !dpop) throw new Error("Missing Event submission binding");
    original ??= body;
    if (!original.equals(body)) {
      throw new Error("Event retry changed the original submission");
    }
    if (proofs.has(dpop)) throw new Error("Event retry reused a DPoP proof");
    proofs.add(dpop);
    if (response.status() !== 503) return true;
    const problem = await response.json();
    return !(problem?.status === 503 && wireErrCode(problem) === "temporarily_unavailable"
      && problem.recovery_class === "retry_exact_backoff");
  };
}

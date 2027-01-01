import type { TestInfo } from "@playwright/test";

// Labels are fixed scenario stages. No browser, account or request data is retained.
export function scenarioTiming(first: string, now = () => performance.now()) {
  const stages: Array<{ stage: string; elapsed_ms: number }> = [];
  let stage = first;
  let start = now();
  function mark(next: string) {
    const end = now();
    stages.push({ stage, elapsed_ms: end - start });
    start = end;
    stage = next;
  }
  return {
    mark,
    async attach(testInfo: TestInfo) {
      mark("teardown");
      await testInfo.attach("scenario-stages.json", {
        contentType: "application/json", body: JSON.stringify(stages),
      });
    },
  };
}

// Every successful task frees a slot immediately. Once a task fails, finish
// only claims already in progress and propagate the original error.
export async function orderedPool<T>(count: number, limit: number, work: (index: number) => Promise<T>) {
  if (!Number.isSafeInteger(count) || count < 0 || !Number.isSafeInteger(limit) || limit < 1) {
    throw new RangeError("Expected non-negative work and positive concurrency");
  }
  const results = new Array<T>(count);
  const elapsedMs = new Array<number>(count);
  let next = 0;
  let failure: { error: unknown } | undefined;
  async function consume() {
    while (!failure && next < count) {
      const index = next++;
      const started = performance.now();
      try {
        results[index] = await work(index);
        elapsedMs[index] = performance.now() - started;
      } catch (error) {
        failure ??= { error };
      }
    }
  }
  const slots = Math.min(limit, count);
  const started = performance.now();
  await Promise.all(Array.from({ length: slots }, consume));
  if (failure) throw failure.error;
  const wallMs = performance.now() - started;
  return {
    results,
    timing: {
      slots, wallMs, elapsedMs,
      idleSlotMs: Math.max(0, wallMs * slots - elapsedMs.reduce((sum, duration) => sum + duration, 0)),
    },
  };
}

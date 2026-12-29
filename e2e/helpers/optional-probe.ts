import { errors } from "@playwright/test";

// Navigation, target loss and malformed data must retain their original stack.
export function requireTransientProbeError(error: unknown): void {
  if (error instanceof errors.TimeoutError ||
      (error instanceof Error && error.message.includes("Element is not attached to the DOM"))) return;
  throw error;
}

export function optionalProbe<T>(fallback: T): (error: unknown) => T {
  return (error) => {
    requireTransientProbeError(error);
    return fallback;
  };
}

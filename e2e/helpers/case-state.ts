// Register module-owned state once. An automatic fixture releases every
// credential and pending association when its case finishes, including on failure.
const resetters = new Set<() => void>();

export function registerCaseCleanup(reset: () => void): void {
  resetters.add(reset);
}

export function resetCaseState(): void {
  for (const reset of resetters) reset();
}

export function caseMap<K, V>(): Map<K, V> {
  const map = new Map<K, V>();
  registerCaseCleanup(() => map.clear());
  return map;
}

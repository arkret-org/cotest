// Joint API uses the same browserless file set as the selection validator.
import { readFileSync } from "node:fs";
import path from "node:path";

// Every entry is workspace-relative, and every entry the Playwright projects
// care about lives under the suite's own test root.
const TESTS_PREFIX = "cotest/e2e/tests/";

type ApiOnlyManifest = {
  specialized_api_lanes?: unknown;
};

function fail(reason: string): never {
  throw new Error(
    `config/api-test-selection.json cannot drive the joint-api project: ${reason}`,
  );
}

function specializedSources(value: unknown): string[] {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    fail("specialized_api_lanes must be a string array");
  }
  return value as string[];
}

/**
 * Spec paths, relative to the suite `testDir` (`./tests`), that reach no
 * browser.
 *
 * Fails closed: a manifest that cannot be read, a duplicate entry, a path that
 * escapes the test root, or a listed spec that is not on disk aborts the
 * Playwright run rather than silently selecting fewer tests. Selecting nothing
 * is also an error — a `joint-api` run that collects zero files would report
 * green having tested nothing.
 */
export function apiOnlyTestMatch(e2eRoot: string): string[] {
  const manifestPath = path.resolve(e2eRoot, "..", "config/api-test-selection.json");
  let manifest: ApiOnlyManifest;
  try {
    manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as ApiOnlyManifest;
  } catch (error) {
    fail(`${manifestPath} is unreadable (${String(error)})`);
  }

  const sources = specializedSources(manifest.specialized_api_lanes);

  const seen = new Set<string>();
  const relative: string[] = [];
  for (const source of sources) {
    if (seen.has(source)) {
      fail(`duplicate source ${source}`);
    }
    seen.add(source);
    if (!source.startsWith(TESTS_PREFIX) || source.includes("..")) {
      fail(`source outside ${TESTS_PREFIX}: ${source}`);
    }
    const withinTests = source.slice(TESTS_PREFIX.length);
    // `testMatch` entries are matched against the file path, so a spec that no
    // longer exists would just contribute nothing. The Python gate already
    // refuses that state; check here too, because this project's whole claim is
    // that its selection equals the manifest.
    const onDisk = path.resolve(e2eRoot, "tests", withinTests);
    try {
      readFileSync(onDisk);
    } catch {
      fail(`listed source is not on disk: ${source}`);
    }
    relative.push(withinTests);
  }

  if (relative.length === 0) {
    fail("selected no specs; delete the project instead of running it empty");
  }
  return relative;
}

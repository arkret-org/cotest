import { expect, type APIRequestContext, type Page } from "../../helpers/arkret-test";
import { mlsCommitEpochs } from "../../helpers/coland-api/mls";
import { scanRealmStreamApi } from "../../helpers/coland-api";

export type E2eeStorageEvidence = {
  secureEntryKeys: string[];
  localStorageE2eeKeys: string[];
  localStoragePlaintextMatches: string[];
  indexedDbPlaintextMatches: string[];
  encryptedSecureEntryCount: number;
  wrappingKeyExtractable: boolean | null;
};

export async function waitForMlsCommit(
  request: APIRequestContext,
  realmId: string,
  recipientId: string,
  currentGrant: () => Promise<string>,
  minimumEpoch = 1,
  afterPosition?: number,
): Promise<void> {
  await expect
    .poll(async () => {
      for (;;) {
        const page = await scanRealmStreamApi(request, await currentGrant(), realmId, {
          limit: 500, afterPosition, waitForJoinedCut: true,
        });
        if (page.events.some(event => event.kind === "ak.mls.commit"
            && mlsCommitEpochs(event).next >= BigInt(minimumEpoch))) return true;
        const end = page.commits.at(-1);
        if (!end) return false;
        const next = Number(end.stream_position);
        expect(next).toBeGreaterThan(afterPosition ?? -1);
        afterPosition = next;
        if (!page.truncated) return false;
      }
    },
      {
        timeout: 120_000,
        intervals: [1_000, 2_000, 5_000],
        message: `MLS member-add Commit for ${recipientId} was not accepted in ${realmId}`,
      },
    )
    .toBe(true);
}

// Inspect only the raw persistence representation. This deliberately does not
// decrypt the secure entry: the acceptance boundary is that localStorage has no
// E2EE mirror, IndexedDB contains only IV+ciphertext records, and its wrapping
// CryptoKey remains non-extractable.
export async function readE2eeStorageEvidence(
  page: Page,
  plaintextMarkers: string[],
): Promise<E2eeStorageEvidence> {
  return page.evaluate(async (markers) => {
    const prefix = "inkson.e2ee_plaintext_cache.v1.";
    const localStorageKeys: string[] = [];
    const localStorageValues: string[] = [];
    for (let index = 0; index < window.localStorage.length; index += 1) {
      const key = window.localStorage.key(index);
      if (!key) continue;
      localStorageKeys.push(key);
      localStorageValues.push(window.localStorage.getItem(key) ?? "");
    }

    const requestResult = (request: IDBRequest): Promise<unknown> =>
      new Promise((resolve, reject) => {
        request.onsuccess = () => resolve(request.result);
        request.onerror = () =>
          reject(request.error ?? new Error("IndexedDB request failed"));
      });
    const openRequest = window.indexedDB.open("inkson.secret.inkson", 1);
    const db = (await requestResult(openRequest)) as IDBDatabase;
    try {
      const entriesTx = db.transaction("entries", "readonly");
      const entries = entriesTx.objectStore("entries");
      const [keysResult, valuesResult] = await Promise.all([
        requestResult(entries.getAllKeys()),
        requestResult(entries.getAll()),
      ]);
      const keys = (keysResult as IDBValidKey[]).map(String);
      const values = valuesResult as Array<{ iv?: unknown; ct?: unknown }>;
      const secureEntryIndexes = keys
        .map((key, index) => (key.startsWith(prefix) ? index : -1))
        .filter((index) => index >= 0);
      const toBytes = (value: unknown): Uint8Array => {
        if (value instanceof Uint8Array) return value;
        if (value instanceof ArrayBuffer) return new Uint8Array(value);
        return new Uint8Array();
      };
      const rawIndexedDbText = values
        .flatMap((value) => [toBytes(value.iv), toBytes(value.ct)])
        .map((bytes) => new TextDecoder().decode(bytes))
        .join("\n");
      const encryptedSecureEntryCount = secureEntryIndexes.filter((index) => {
        const value = values[index];
        return (
          toBytes(value?.iv).byteLength === 12 &&
          toBytes(value?.ct).byteLength > 16
        );
      }).length;

      const wrappingTx = db.transaction("wrapping_keys", "readonly");
      const wrappingKey = (await requestResult(
        wrappingTx.objectStore("wrapping_keys").get("primary"),
      )) as CryptoKey | undefined;

      return {
        secureEntryKeys: secureEntryIndexes.map((index) => keys[index]),
        localStorageE2eeKeys: localStorageKeys.filter((key) =>
          key.includes(prefix),
        ),
        localStoragePlaintextMatches: markers.filter((marker) =>
          localStorageValues.some((value) => value.includes(marker)),
        ),
        indexedDbPlaintextMatches: markers.filter((marker) =>
          rawIndexedDbText.includes(marker),
        ),
        encryptedSecureEntryCount,
        wrappingKeyExtractable:
          typeof wrappingKey?.extractable === "boolean"
            ? wrappingKey.extractable
            : null,
      };
    } finally {
      db.close();
    }
  }, plaintextMarkers);
}

export async function assertE2eeStorageIsHardened(
  page: Page,
  plaintextMarkers: string[],
): Promise<void> {
  await expect
    .poll(() => readE2eeStorageEvidence(page, plaintextMarkers), {
      timeout: 30_000,
      intervals: [250, 500, 1_000],
      message: "account-scoped E2EE secure cache never reached IndexedDB",
    })
    .toMatchObject({
      localStorageE2eeKeys: [],
      localStoragePlaintextMatches: [],
      indexedDbPlaintextMatches: [],
      wrappingKeyExtractable: false,
    });

  const persisted = await readE2eeStorageEvidence(page, plaintextMarkers);
  expect(persisted.secureEntryKeys).toHaveLength(1);
  expect(persisted.encryptedSecureEntryCount).toBe(1);
}

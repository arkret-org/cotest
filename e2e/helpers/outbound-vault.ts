import type { Page } from "@playwright/test";

export type OutboundVault = {
  name: string;
  state: Record<string, any>;
  baseline: Array<{ name: string; iv: number[]; ct: number[] }>;
  paged: boolean;
  checkpoints?: Array<{ scope: string; group: unknown; epoch: unknown; ref: unknown }>;
};

// Fixture diagnostics only. Decode exactly the bytes committed by the root.
export async function readOutboundVaults(page: Page, retainBaseline = false, includeCheckpoints = false): Promise<OutboundVault[]> {
  return page.evaluate(async ({ retain, includeCheckpoints }) => {
    const read = <T>(request: IDBRequest<T>): Promise<T> => new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const db = await read(indexedDB.open("inkson.secret.inkson", 1));
    try {
      const tx = db.transaction(["entries", "wrapping_keys"], "readonly");
      const [key, names, entries] = await Promise.all([
        read(tx.objectStore("wrapping_keys").get("primary")) as Promise<CryptoKey>,
        read(tx.objectStore("entries").getAllKeys()), read(tx.objectStore("entries").getAll()),
      ]);
      if (!key || key.extractable) throw new Error("outbound vault needs its non-extractable wrapping key");
      const values = new Map(names.map((name, index) => [String(name), entries[index] as { iv: Uint8Array; ct: Uint8Array }]));
      const decrypt = async (name: string) => {
        const entry = values.get(name);
        if (!entry) throw new Error("committed outbound page is missing");
        return new Uint8Array(await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: Uint8Array.from(entry.iv).buffer }, key, Uint8Array.from(entry.ct).buffer,
        ));
      };
      const checkpoints: NonNullable<OutboundVault["checkpoints"]> = [];
      if (includeCheckpoints) for (const name of values.keys()) {
        if (!name.startsWith("inkson.local_state.v1.account.")) continue;
        const account = JSON.parse(new TextDecoder().decode(await decrypt(name)));
        for (const [scope, snapshot] of Object.entries(account.mls_snapshots ?? {})) {
          const value = snapshot as Record<string, unknown>;
          checkpoints.push({ scope, group: value.group_id, epoch: value.epoch, ref: value.group_state_event_id });
        }
      }
      const digest = async (bytes: Uint8Array) => Array.from(new Uint8Array(await crypto.subtle.digest(
        "SHA-256", Uint8Array.from(bytes).buffer,
      )), value => value.toString(16).padStart(2, "0")).join("");
      const vaults: OutboundVault[] = [];
      for (const name of values.keys()) {
        if (!name.startsWith("inkson.outbound.v1::") || !name.endsWith(".standard")) continue;
        const baseline: OutboundVault["baseline"] = [];
        const decode = async (entryName: string, hash?: string) => {
          const entry = values.get(entryName);
          if (!entry) throw new Error("committed outbound page is missing");
          const bytes = await decrypt(entryName);
          if (hash !== undefined && await digest(bytes) !== hash) throw new Error("outbound page differs from committed root");
          if (retain) baseline.push({ name: entryName, iv: Array.from(entry.iv), ct: Array.from(entry.ct) });
          return JSON.parse(new TextDecoder().decode(bytes));
        };
        const root = await decode(name);
        const paged = Array.isArray(root.pages);
        let state = root;
        if (paged) {
          if (typeof root.metadata !== "string" || !/^[0-9a-f]{64}$/.test(root.metadata)
            || root.pages.some((hash: unknown) => typeof hash !== "string" || !/^[0-9a-f]{64}$/.test(hash))) {
            throw new Error("invalid outbound root digests");
          }
          state = await decode(`${name}.metadata`, root.metadata);
          if (state.commit_position !== 0 || !Array.isArray(state.items) || state.items.length !== 0) {
            throw new Error("invalid outbound metadata");
          }
          const items = [];
          for (const [index, hash] of root.pages.entries()) {
            const part = await decode(`${name}.page.${index}`, hash);
            if (!Array.isArray(part) || part.length === 0 || part.length > 8
              || (index + 1 < root.pages.length && part.length !== 8)) throw new Error("invalid outbound page length");
            items.push(...part);
          }
          state.items = items;
          state.commit_position = root.commit_position;
        }
        if (!Array.isArray(state.items)) throw new Error("invalid outbound vault state");
        vaults.push({ name, state, baseline, paged, ...(includeCheckpoints ? { checkpoints } : {}) });
      }
      return vaults;
    } finally { db.close(); }
  }, { retain: retainBaseline, includeCheckpoints });
}

// A local damage cut must preserve page integrity and reject a concurrent writer.
export async function writeOutboundVaultFault(page: Page, vault: OutboundVault): Promise<void> {
  if (!vault.baseline.length) throw new Error("the fault needs an exact encrypted baseline");
  await page.evaluate(async snapshot => {
    const read = <T>(request: IDBRequest<T>): Promise<T> => new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const db = await read(indexedDB.open("inkson.secret.inkson", 1));
    try {
      const key = await read(db.transaction("wrapping_keys", "readonly").objectStore("wrapping_keys").get("primary")) as CryptoKey;
      if (!key || key.extractable) throw new Error("outbound fault needs its original non-extractable wrapping key");
      const updates: Array<{ name: string; iv: Uint8Array; ct: Uint8Array }> = [];
      const encode = async (name: string, value: unknown) => {
        const bytes = new TextEncoder().encode(JSON.stringify(value));
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes));
        updates.push({ name, iv, ct });
        return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), byte => byte.toString(16).padStart(2, "0")).join("");
      };
      if (snapshot.paged) {
        const metadata = { ...snapshot.state, items: [], commit_position: 0 };
        const hash = await encode(`${snapshot.name}.metadata`, metadata);
        const pages = [];
        for (let index = 0; index < snapshot.state.items.length; index += 8) {
          pages.push(await encode(`${snapshot.name}.page.${index / 8}`, snapshot.state.items.slice(index, index + 8)));
        }
        await encode(snapshot.name, { pages, metadata: hash, commit_position: snapshot.state.commit_position });
      } else await encode(snapshot.name, snapshot.state);
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction("entries", "readwrite");
        const store = tx.objectStore("entries");
        let remaining = snapshot.baseline.length;
        for (const original of snapshot.baseline) {
          const request = store.get(original.name);
          request.onsuccess = () => {
            const current = request.result as { iv: Uint8Array; ct: Uint8Array } | undefined;
            if (!current || current.iv.length !== original.iv.length || current.ct.length !== original.ct.length
              || current.iv.some((value, index) => value !== original.iv[index])
              || current.ct.some((value, index) => value !== original.ct[index])) { tx.abort(); return; }
            if (--remaining === 0) {
              const nextNames = new Set(updates.map(value => value.name));
              for (const old of snapshot.baseline) if (!nextNames.has(old.name)) store.delete(old.name);
              for (const { name, iv, ct } of updates) store.put({ iv, ct }, name);
            }
          };
        }
        tx.oncomplete = () => resolve();
        tx.onabort = () => reject(tx.error ?? new Error("outbound vault changed during the local fault cut"));
      });
    } finally { db.close(); }
  }, vault);
}

type DiagnosticRow = { sequence: number; value: string };
type DiagnosticPriority = "normal" | "critical" | "phase" | "exception";

export function accountViewerHandleDiagnostic(value: unknown, principal: string, at: number) {
  const record = (item: unknown): Record<string, unknown> =>
    item !== null && typeof item === "object" && !Array.isArray(item)
      ? item as Record<string, unknown> : {};
  const viewer = record(value);
  const claim = record(viewer.primary_handle_claim);
  const core = record(claim.claim);
  const subject = record(core.subject_account_id);
  return {
    type: "account-viewer-handle",
    claim_present: viewer.primary_handle_claim != null,
    viewer_principal_matches: viewer.principal_id === principal,
    claim_principal_matches: typeof subject.principal_id === "string" &&
      subject.principal_id === viewer.principal_id,
    handle: typeof core.handle === "string" ? core.handle : null,
    verified: claim.status === "verified",
    revoked: claim.revocation != null,
    fresh: typeof claim.cache_expires_at === "string" && Date.parse(claim.cache_expires_at) > at,
    unexpired: core.expires_at == null ||
      (typeof core.expires_at === "string" && Date.parse(core.expires_at) > at),
  };
}

class DiagnosticRing {
  private readonly rows: DiagnosticRow[] = [];
  private cursor = 0;
  private readonly capacity: number;

  constructor(capacity: number) {
    this.capacity = capacity;
  }

  push(row: DiagnosticRow): boolean {
    if (this.rows.length < this.capacity) {
      this.rows.push(row);
      return false;
    }
    this.rows[this.cursor] = row;
    this.cursor = (this.cursor + 1) % this.capacity;
    return true;
  }

  snapshot(): DiagnosticRow[] {
    return [...this.rows.slice(this.cursor), ...this.rows.slice(0, this.cursor)];
  }
}

export function sessionDiagnosticPriority(line: string): DiagnosticPriority {
  let row: { type?: unknown; text?: unknown };
  try {
    row = JSON.parse(line);
  } catch {
    return "normal";
  }
  if (!row || typeof row !== "object") return "normal";
  const text = typeof row.text === "string" ? row.text : "";
  if (row.type === "pageerror" || /panicked at|RuntimeError/.test(text)) {
    return "exception";
  }
  if (text.includes("joint Sidecar preparation stage")) return "phase";
  if (["error", "warning", "http-error", "requestfailed"].includes(String(row.type)) ||
    /Sidecar access preparation will resume|Sidecar restore failed|owned Agent inventory read will resume/.test(text)) {
    return "critical";
  }
  return "normal";
}

export class SessionDiagnostics {
  private readonly head: DiagnosticRow[] = [];
  // Keep runtime exceptions independent of routine warnings as well as renders.
  // All shares together retain the existing 5000-line artifact bound.
  private readonly tail = new DiagnosticRing(2999);
  private readonly critical = new DiagnosticRing(468);
  private readonly phases = new DiagnosticRing(500);
  private readonly exceptions = new DiagnosticRing(32);
  private previous?: { key: string; row: DiagnosticRow; copies: number };
  private sequence = 0;
  private omitted = 0;

  push(line: string, priority: DiagnosticPriority = sessionDiagnosticPriority(line)): void {
    const value = line.length > 4000
      ? `${line.slice(0, 4000)}... [truncated]`
      : line;
    const row = { sequence: this.sequence++, value };
    // Only fold consecutive routine console rows. Keep every error and
    // milestone, and never reparse or copy a truncated payload.
    if (priority === "normal" && line.length <= 3800 && line.startsWith("{")) {
      let event;
      try { event = JSON.parse(line); } catch { /* Keep the original line. */ }
      if (["log", "debug", "info"].includes(event?.type) && typeof event.text === "string") {
        const key = JSON.stringify({ ...event, ts: undefined });
        if (this.previous?.key === key) {
          const previous = this.previous;
          previous.row.value = JSON.stringify({ ...JSON.parse(previous.row.value), repetitions: ++previous.copies });
          return;
        }
        this.previous = { key, row, copies: 1 };
      } else {
        this.previous = undefined;
      }
    } else {
      this.previous = undefined;
    }
    if (this.head.length < 1000) {
      this.head.push(row);
    } else {
      const ring = priority === "exception" ? this.exceptions
        : priority === "phase" ? this.phases : priority === "critical" ? this.critical : this.tail;
      if (ring.push(row)) this.omitted += 1;
    }
  }

  lines(): string[] {
    const retained = [...this.tail.snapshot(), ...this.critical.snapshot(), ...this.phases.snapshot(), ...this.exceptions.snapshot()]
      .sort((a, b) => a.sequence - b.sequence);
    const head = this.head.map((row) => row.value);
    if (this.omitted === 0) return [...head, ...retained.map((row) => row.value)];
    return [
      ...head,
      JSON.stringify({
        type: "diagnostic_truncated",
        retained_lines: this.head.length + retained.length,
        omitted_lines: this.omitted,
      }),
      ...retained.map((row) => row.value),
    ];
  }

  join(separator: string): string {
    return this.lines().join(separator);
  }
}

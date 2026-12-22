// websocket-binding §5. Only a matched server acknowledgement confirms a
// channel. Each socket owns its IDs for the lifetime of that connection.
type ChannelFrame = { kind?: unknown; channel_id?: unknown; operation_id?: unknown };

export class WebSocketChannels {
  private readonly used = new Set<string>();
  private readonly pending = new Map<string, string>();
  private readonly active = new Map<string, string>();

  sent(frame: ChannelFrame) {
    const id = frame.channel_id;
    if (typeof id !== "string" || !id) return;
    if (frame.kind === "open" && typeof frame.operation_id === "string" && !this.used.has(id)) {
      this.used.add(id);
      this.pending.set(id, frame.operation_id);
    } else if (frame.kind === "close") {
      this.retire(id);
    }
  }

  received(frame: ChannelFrame) {
    const id = frame.channel_id;
    if (typeof id !== "string" || !id) return;
    if (frame.kind === "closed") this.retire(id);
    if (frame.kind !== "opened") return;
    const operation = this.pending.get(id);
    if (!operation || "operation_id" in frame) return;
    this.pending.delete(id);
    this.active.set(id, operation);
    return { channel_id: id, operation_id: operation };
  }

  operation(id: string) { return this.active.get(id); }

  private retire(id: string) {
    this.used.add(id);
    this.pending.delete(id);
    this.active.delete(id);
  }
}

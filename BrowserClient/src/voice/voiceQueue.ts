// FIFO for short synchronization/negotiation gaps only. The caller chooses
// whether overflow warrants a fresh snapshot, ICE restart or socket reset.
export class VoiceQueue<T> {
  private entries: { value: T; size: number; at: number }[] = [];
  private bytes = 0;

  constructor(private readonly count: number, private readonly capacity: number, private readonly maxAge = 10_000) {}

  push(value: T, size: number) {
    this.expire();
    if (!Number.isSafeInteger(size) || size < 0 || this.entries.length >= this.count || size + this.bytes > this.capacity) return false;
    this.bytes += size;
    this.entries.push({ value, size, at: performance.now() });
    return true;
  }

  shift() {
    this.expire();
    return this.remove();
  }

  clear() {
    this.entries.length = this.bytes = 0;
  }

  private remove() {
    const item = this.entries.shift();
    if (item) this.bytes -= item.size;
    return item?.value;
  }

  private expire() {
    const oldest = performance.now() - this.maxAge;
    while (this.entries[0] && this.entries[0].at < oldest) this.remove();
  }
}

// A single synthesized two-note chime per device, independent of how many
// cards are pending. No audio fetches, capture or hidden autoplay tricks.
export class VoiceRingtone {
  private context: AudioContext | undefined;
  private timer: number | undefined;
  private tone: OscillatorNode | undefined;
  private pending = false;
  private blocked = false;

  constructor(private readonly changed: (blocked: boolean) => void) {}

  setPending(pending: boolean) {
    if (pending === this.pending) return;
    this.pending = pending;
    if (!pending) this.stop();
    else this.enable();
  }

  enable() {
    if (!this.pending) return;
    try {
      const context = this.context ??= new AudioContext();
      context.onstatechange = () => this.update(context);
      this.update(context);
      if (context.state !== "running") {
        void context.resume().then(() => this.update(context), () => this.update(context));
      }
    } catch {
      this.setBlocked(true);
    }
  }

  private setBlocked(value: boolean) {
    if (value === this.blocked) return;
    this.blocked = value;
    this.changed(value);
  }

  private update(context: AudioContext) {
    if (context !== this.context || !this.pending) return;
    this.setBlocked(context.state !== "running");
    if (this.blocked || this.timer !== undefined) return;
    const play = () => {
      this.timer = undefined;
      if (context !== this.context || !this.pending || context.state !== "running") return;
      if (!this.tone) {
        const start = context.currentTime;
        const tone = this.tone = context.createOscillator();
        const volume = context.createGain();
        tone.connect(volume).connect(context.destination);
        volume.gain.setValueAtTime(0, start);
        for (const [offset, frequency] of [[0, 587], [0.21, 784], [0.52, 587], [0.73, 784]] as const) {
          const at = start + offset;
          tone.frequency.setValueAtTime(frequency, at);
          volume.gain.linearRampToValueAtTime(0.085, at + 0.016);
          volume.gain.exponentialRampToValueAtTime(0.001, at + 0.18);
          volume.gain.setValueAtTime(0, at + 0.19);
        }
        tone.onended = () => {
          tone.disconnect();
          volume.disconnect();
          if (this.tone === tone) this.tone = undefined;
        };
        tone.start(start);
        tone.stop(start + 0.94);
      }
      this.timer = window.setTimeout(play, 3_400);
    };
    play();
  }

  stop() {
    this.pending = false;
    window.clearTimeout(this.timer);
    this.timer = undefined;
    this.tone?.disconnect();
    this.tone = undefined;
    const context = this.context;
    this.context = undefined;
    if (context) {
      context.onstatechange = null;
      void context.close().catch(() => {});
    }
    this.setBlocked(false);
  }
}

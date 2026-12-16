interface Monitor {
  source: MediaStreamAudioSourceNode;
  analyser: AnalyserNode;
  track: MediaStreamTrack;
  aboveSince: number | undefined;
  lastActive: number;
  speaking: boolean;
}

const defaults = { threshold: 0.018, attack: 55, release: 330, interval: 40 };

// One context, sample buffer and timer per call. The analyser output is never
// connected to speakers. Only state transitions reach the presentation layer.
export class VoiceActivity {
  private readonly context = new AudioContext();
  private readonly monitors = new Map<string, Monitor>();
  private readonly samples = new Float32Array(2048);
  private timer: number | undefined;

  constructor(private readonly change: (id: string, speaking: boolean) => void,
    private readonly availability: () => void, private readonly settings = defaults) {
    this.context.onstatechange = () => {
      if (this.blocked) for (const id of this.monitors.keys()) this.clear(id);
      this.availability();
    };
    this.resume();
  }

  get blocked() {
    return this.context.state !== "running";
  }

  resume() {
    if (this.blocked) void this.context.resume().catch(this.availability);
  }

  watch(id: string, track: MediaStreamTrack) {
    this.remove(id);
    const source = this.context.createMediaStreamSource(new MediaStream([track]));
    const analyser = this.context.createAnalyser();
    analyser.fftSize = this.samples.length;
    source.connect(analyser);
    this.monitors.set(id, { source, analyser, track, aboveSince: undefined, lastActive: 0, speaking: false });
    if (this.timer === undefined) this.timer = window.setInterval(() => this.measure(), this.settings.interval);
  }

  private measure() {
    if (this.blocked) return;
    const now = performance.now();
    for (const [id, monitor] of this.monitors) {
      const { track, analyser } = monitor;
      if (!track.enabled || track.muted || track.readyState !== "live") {
        this.clear(id);
        continue;
      }
      analyser.getFloatTimeDomainData(this.samples);
      let sum = 0;
      for (const value of this.samples) sum += value * value;
      if (Math.sqrt(sum / this.samples.length) >= this.settings.threshold) {
        monitor.aboveSince ??= now;
        monitor.lastActive = now;
        if (!monitor.speaking && now - monitor.aboveSince >= this.settings.attack) {
          monitor.speaking = true;
          this.change(id, true);
        }
      } else {
        monitor.aboveSince = undefined;
        if (monitor.speaking && now - monitor.lastActive >= this.settings.release) this.clear(id);
      }
    }
    this.samples.fill(0);
  }

  clear(id: string) {
    const monitor = this.monitors.get(id);
    if (!monitor) return;
    monitor.aboveSince = undefined;
    if (monitor.speaking) {
      monitor.speaking = false;
      this.change(id, false);
    }
  }

  remove(id: string) {
    this.clear(id);
    const monitor = this.monitors.get(id);
    monitor?.source.disconnect();
    monitor?.analyser.disconnect();
    this.monitors.delete(id);
    if (!this.monitors.size) {
      window.clearInterval(this.timer);
      this.timer = undefined;
    }
  }

  close() {
    for (const id of this.monitors.keys()) this.remove(id);
    this.context.onstatechange = null;
    void this.context.close().catch(() => {});
  }
}

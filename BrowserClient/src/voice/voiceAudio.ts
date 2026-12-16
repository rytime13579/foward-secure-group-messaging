import { VoiceFailure } from "./voiceTypes";
import { VoiceActivity } from "./voiceActivity";

export interface VoiceMediaEvents {
  changed(): void;
  stopped(): void;
}

export async function microphone(signal: AbortSignal): Promise<MediaStreamTrack> {
  if (!globalThis.isSecureContext || !navigator.mediaDevices?.getUserMedia || !globalThis.RTCPeerConnection) {
    throw new VoiceFailure("Calls need HTTPS and a browser with WebRTC and microphone access.");
  }
  let stream: MediaStream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
  } catch (error) {
    if (error instanceof DOMException) {
      if (error.name === "NotAllowedError" || error.name === "SecurityError") {
        throw new VoiceFailure("Allow microphone access in your browser to join a call.");
      }
      if (error.name === "NotFoundError") throw new VoiceFailure("Connect a microphone and try again.");
      if (error.name === "NotReadableError") throw new VoiceFailure("Your microphone is busy or unavailable.");
    }
    throw new VoiceFailure("Could not start microphone capture. Check your audio settings.");
  }
  const [track] = stream.getAudioTracks();
  for (const item of stream.getTracks()) {
    if (signal.aborted || item !== track || track?.readyState !== "live") item.stop();
  }
  signal.throwIfAborted();
  if (!track || track.readyState !== "live") throw new VoiceFailure("No working microphone was found.");
  return track;
}

export type AudioStatus = "connecting" | "connected" | "reconnecting" | "failed" | "blocked";

export class RemoteAudio {
  private readonly element = new Audio();
  private closed = false;
  private playing = false;
  private blocked = false;

  constructor(readonly track: MediaStreamTrack, private readonly changed: () => void) {
    this.element.srcObject = new MediaStream([track]);
    this.element.onplaying = () => {
      this.playing = true;
      this.blocked = false;
      changed();
    };
    this.element.onpause = () => {
      this.blocked = true;
      this.playing = false;
      changed();
    };
    this.element.onwaiting = () => {
      this.playing = false;
      changed();
    };
    track.onmute = track.onunmute = track.onended = changed;
    this.play();
  }

  get status(): AudioStatus {
    if (this.track.readyState === "ended") return "failed";
    if (this.blocked) return "blocked";
    return this.playing && !this.track.muted ? "connected" : "connecting";
  }

  play() {
    void this.element.play().catch(() => {
      if (this.closed) return;
      this.blocked = true;
      this.changed();
    });
  }

  close() {
    this.closed = true;
    this.element.onplaying = this.element.onwaiting = this.element.onpause = null;
    this.track.onmute = this.track.onunmute = this.track.onended = null;
    this.element.pause();
    this.element.srcObject = null;
    this.track.stop();
  }
}

// The microphone is shared by every RTCRtpSender. Muting produces silent
// samples on those senders without renegotiating or allocating a new stream.
export class VoiceAudio {
  private activity: VoiceActivity | undefined;
  private local: MediaStreamTrack | undefined;
  private suspended = false;
  readonly speaking = new Set<string>();
  muted = false;

  constructor(private readonly deviceId: string, private readonly events: VoiceMediaEvents) {}

  async capture(signal: AbortSignal) {
    if (!globalThis.AudioContext) throw new VoiceFailure("Calls require a browser with Web Audio support.");
    this.activity = new VoiceActivity((id, speaking) => {
      if (speaking) this.speaking.add(id);
      else this.speaking.delete(id);
      this.events.changed();
    }, this.events.changed);
    const track = await microphone(signal);
    if (signal.aborted) { track.stop(); return; }
    this.local = track;
    track.onended = this.events.stopped;
    this.activity.watch(this.deviceId, track);
    this.update();
  }

  get track() {
    if (!this.local || this.local.readyState !== "live") throw new VoiceFailure("Microphone disconnected.");
    return this.local;
  }

  get blocked() { return this.activity?.blocked ?? false; }

  resume() { this.activity?.resume(); }

  watch(id: string, remote: MediaStreamTrack) { this.activity?.watch(id, remote); }

  remove(id: string) { this.activity?.remove(id); }

  mute() {
    this.muted = !this.muted;
    this.update();
  }

  suspend(value: boolean) {
    if (value === this.suspended) return;
    this.suspended = value;
    this.update();
  }

  private update() {
    if (!this.local) return;
    this.local.enabled = !this.muted && !this.suspended;
    if (!this.local.enabled) this.activity?.clear(this.deviceId);
    this.events.changed();
  }

  close() {
    if (this.local) {
      this.local.onended = null;
      this.local.stop();
      this.local = undefined;
    }
    this.activity?.close();
    this.activity = undefined;
    this.speaking.clear();
  }
}

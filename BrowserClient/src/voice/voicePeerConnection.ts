import type { VoiceSignal } from "discord2-security-ts";
import { RemoteAudio } from "./voiceAudio";
import type { AudioStatus, VoiceAudio } from "./voiceAudio";
import { audioDescription, candidate } from "./voiceProfile";
import type { Description } from "./voiceProfile";
import { VoiceQueue } from "./voiceQueue";
import { bytes } from "./voiceSignaling";
import type { SignedSignal, VoiceSignaling } from "./voiceSignaling";
import type { VoiceIdentity, VoicePeer } from "./voiceTypes";

type Ice = VoiceSignal["payload"] | null;
const iceSize = (ice: Ice) => bytes(JSON.stringify(ice));

class Negotiation {
  local?: Description;
  remote?: Description;
  sentEnd = false;
  receivedEnd = false;
  readonly localIce = new VoiceQueue<Ice>(64, 128 * 1024);
  readonly remoteIce = new VoiceQueue<Ice>(64, 128 * 1024);

  constructor(readonly id: string) {}

  clear() {
    this.localIce.clear();
    this.remoteIce.clear();
  }
}

// A single generation pair. All changes of SDP and remote ICE run through
// the same finite queue, including local offers and restarts.
export class VoicePeerConnection {
  private readonly pc: RTCPeerConnection;
  private readonly polite: boolean;
  private readonly work: VoiceQueue<() => Promise<void>>;
  private readonly retired = new Set<string>();
  private negotiation: Negotiation | undefined;
  private playback: RemoteAudio | undefined;
  private makingOffer = false;
  private isSettingRemoteAnswerPending = false;
  private running = false;
  private closed = false;
  private connectedOnce = false;
  private restartTimer: number | undefined;
  private stableTimer: number | undefined;
  private attempts = 0;
  private failed = false;

  constructor(readonly remote: VoicePeer, private readonly identity: VoiceIdentity, localId: string,
    private readonly signaling: VoiceSignaling, config: RTCConfiguration,
    private readonly audio: VoiceAudio, private readonly changed: () => void) {
    this.polite = localId > remote.device_id;
    this.work = new VoiceQueue(Math.min(64, signaling.limits.queue_size), 512 * 1024);
    if (signaling.relayOnly && config.iceTransportPolicy !== "relay") throw new Error("Missing relay policy");
    const pc = this.pc = new RTCPeerConnection(config);
    pc.ontrack = ({ track }) => {
      if (this.closed || track.kind !== "audio") { track.stop(); return; }
      this.playback?.close();
      this.playback = new RemoteAudio(track, () => this.check());
      this.audio.watch(remote.device_id, track);
      this.check();
    };
    pc.onicecandidate = ({ candidate }) => this.gather(candidate);
    pc.onconnectionstatechange = pc.oniceconnectionstatechange = () => this.check();
    pc.onnegotiationneeded = () => {
      // Only one initial offer. Once stable, either peer may renegotiate.
      if (this.polite && !pc.remoteDescription) return;
      this.enqueue(() => this.offer(false));
    };
    try {
      pc.addTrack(audio.track);
      this.recoverIn(12_000);
    } catch (error) {
      this.close();
      throw error;
    }
  }

  get status(): AudioStatus {
    if (this.failed || this.closed) return "failed";
    if (this.pc.connectionState === "connected" && this.playback) return this.playback.status;
    return this.connectedOnce || this.attempts ? "reconnecting" : "connecting";
  }

  play() { this.playback?.play(); }

  receive(frame: SignedSignal, size: number, replay: { last: number }) {
    if (this.closed || !this.signaling.verify(frame, this.remote, this.identity, replay.last)) return;
    replay.last = frame.signal.sequence;
    this.enqueue(() => this.apply(frame.signal), size);
  }

  configure(config: RTCConfiguration) {
    if (this.closed) return;
    if (this.signaling.relayOnly && config.iceTransportPolicy !== "relay") throw new Error("Missing relay policy");
    this.pc.setConfiguration(config);
    // Renewal must not keep resetting an exhausted recovery budget. A
    // scheduled retry already uses the updated configuration.
    if (!this.failed && this.restartTimer === undefined) this.enqueue(() => this.offer(true));
  }

  restart() {
    if (this.closed) return;
    this.attempts = 0;
    this.failed = false;
    this.enqueue(() => this.offer(true));
    this.recoverIn(12_000);
    this.changed();
  }

  private check() {
    if (this.closed) return;
    const playback = this.playback?.status;
    if (this.pc.connectionState === "connected" && (playback === "connected" || playback === "blocked")) {
      this.connectedOnce = true;
      this.failed = false;
      window.clearTimeout(this.restartTimer);
      this.restartTimer = undefined;
      this.stableTimer ??= window.setTimeout(() => { this.attempts = 0; this.stableTimer = undefined; }, 5000);
    } else {
      window.clearTimeout(this.stableTimer);
      this.stableTimer = undefined;
      if (this.pc.connectionState === "failed" || this.pc.iceConnectionState === "failed"
          || playback === "failed") this.recoverIn(1000);
      else if (this.pc.connectionState === "disconnected") this.recoverIn(3500);
      else this.recoverIn(12_000);
    }
    this.changed();
  }

  private recoverIn(delay: number) {
    if (this.closed || this.failed || this.restartTimer !== undefined) return;
    this.restartTimer = window.setTimeout(() => {
      this.restartTimer = undefined;
      if (this.attempts >= 3) {
        this.failed = true;
        this.changed();
        return;
      }
      this.attempts++;
      this.enqueue(() => this.offer(true));
      this.recoverIn(Math.min(15_000, 3000 * 2 ** this.attempts));
      this.changed();
    }, delay + Math.random() * 400);
  }

  private enqueue(task: () => Promise<void>, size = 1) {
    if (this.closed) return;
    if (!this.work.push(task, size)) {
      this.recoverIn(1000);
      return;
    }
    if (!this.running) void this.run();
  }

  private async run() {
    this.running = true;
    try {
      for (let task = this.work.shift(); task && !this.closed; task = this.work.shift()) {
        try {
          await task();
        } catch {
          // Native errors can contain descriptions, candidates or addresses.
          this.recoverIn(1000);
        }
      }
    } finally {
      this.running = false;
    }
  }

  private retire(id: string) {
    this.retired.add(id);
    if (this.retired.size > 32) this.retired.delete(this.retired.values().next().value!);
  }

  private begin(id: string) {
    if (this.negotiation) {
      this.retire(this.negotiation.id);
      this.negotiation.clear();
    }
    return this.negotiation = new Negotiation(id);
  }

  private async offer(restart: boolean) {
    if (this.closed || this.makingOffer) return;
    if (restart && this.pc.signalingState === "have-local-offer") {
      await this.pc.setLocalDescription({ type: "rollback" });
    }
    if (this.closed || this.pc.signalingState !== "stable") return;
    this.makingOffer = true;
    try {
      const current = this.begin(crypto.randomUUID());
      if (restart) {
        this.signaling.send(this.remote, "voice.signal.restart", current.id, {});
        this.pc.restartIce();
      }
      await this.describe(current, true);
    } finally {
      this.makingOffer = false;
    }
  }

  private async describe(current: Negotiation, offer: boolean) {
    await this.pc.setLocalDescription();
    if (this.closed || current !== this.negotiation) return;
    const local = this.pc.localDescription;
    const expected = offer ? "offer" : "answer";
    const checked = local && audioDescription(local.sdp, offer, this.signaling.limits, this.signaling.relayOnly);
    if (!local || local.type !== expected || !checked) throw new Error("Invalid local audio description");
    this.signaling.send(this.remote, offer ? "voice.signal.offer" : "voice.signal.answer", current.id, { sdp: local.sdp });
    current.local = checked;
    for (let ice = current.localIce.shift(); ice !== undefined; ice = current.localIce.shift()) {
      this.sendIce(current, ice);
    }
  }

  private gather(item: RTCIceCandidate | null) {
    const current = this.negotiation;
    if (this.closed || !current || current.sentEnd) return;
    if (item?.candidate && this.signaling.relayOnly && item.type !== "relay") return;
    if (!item && this.pc.iceGatheringState !== "complete") return;
    const ice = item?.candidate ? { candidate: item.candidate, sdpMid: item.sdpMid,
      sdpMLineIndex: item.sdpMLineIndex ?? 0, usernameFragment: item.usernameFragment } : null;
    if (!current.local) {
      if (!current.localIce.push(ice, iceSize(ice))) this.recoverIn(1000);
      return;
    }
    try {
      this.sendIce(current, ice);
    } catch {
      this.recoverIn(1000);
    }
  }

  private sendIce(current: Negotiation, data: Ice) {
    if (current.sentEnd) return;
    if (data === null) {
      this.signaling.send(this.remote, "voice.signal.ice_complete", current.id, {});
      current.sentEnd = true;
    } else if (candidate(data, this.signaling.limits, current.local, this.signaling.relayOnly)) {
      this.signaling.send(this.remote, "voice.signal.ice_candidate", current.id, data);
    }
  }

  private async apply({ type, negotiation_id: id, payload }: VoiceSignal) {
    if (this.closed || this.retired.has(id) || type === "voice.signal.restart") return;
    let current = this.negotiation;
    const offer = type === "voice.signal.offer";
    if (!offer && current?.id !== id) return;
    if (offer || type === "voice.signal.answer") {
      if (typeof payload.sdp !== "string") return;
      const remote = audioDescription(payload.sdp, offer, this.signaling.limits);
      if (!remote) return;
      if (offer) {
        if (current?.id === id) return;
        const collision = this.makingOffer || (this.pc.signalingState !== "stable" && !this.isSettingRemoteAnswerPending);
        if (collision && !this.polite) { this.retire(id); return; }
        if (collision) {
          await this.pc.setLocalDescription({ type: "rollback" });
          if (this.closed) return;
        }
        current = this.begin(id);
      } else if (!current || current.remote || this.pc.signalingState !== "have-local-offer") return;
      this.isSettingRemoteAnswerPending = !offer;
      try {
        await this.pc.setRemoteDescription({ type: offer ? "offer" : "answer", sdp: payload.sdp });
      } finally {
        this.isSettingRemoteAnswerPending = false;
      }
      if (this.closed || current !== this.negotiation) return;
      current.remote = remote;
      if (offer) await this.describe(current, false);
      for (let ice = current.remoteIce.shift(); ice !== undefined && !this.closed; ice = current.remoteIce.shift()) {
        await this.addIce(current, ice);
      }
    } else if (current && !current.receivedEnd) {
      const ice = type === "voice.signal.ice_complete" ? null : payload;
      if (current.remote) await this.addIce(current, ice);
      else if (!current.remoteIce.push(ice, iceSize(ice))) this.recoverIn(1000);
    }
  }

  private async addIce(current: Negotiation, data: Ice) {
    if (this.closed || current.receivedEnd) return;
    if (data === null) {
      current.receivedEnd = true;
      await this.pc.addIceCandidate();
    } else {
      const ice = candidate(data, this.signaling.limits, current.remote);
      if (ice) await this.pc.addIceCandidate(ice);
    }
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    window.clearTimeout(this.restartTimer);
    window.clearTimeout(this.stableTimer);
    this.pc.onicecandidate = this.pc.onnegotiationneeded = this.pc.ontrack = null;
    this.pc.onconnectionstatechange = this.pc.oniceconnectionstatechange = null;
    this.negotiation?.clear();
    this.retired.clear();
    this.work.clear();
    this.audio.remove(this.remote.device_id);
    this.playback?.close();
    this.pc.close();
  }
}

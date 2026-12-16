import { BrowserAuthError } from "../chat/browserAuth";
import { retryDelay, VoiceApi } from "./voiceApi";
import { VoiceAudio } from "./voiceAudio";
import type { AudioStatus } from "./voiceAudio";
import { VoicePeerConnection } from "./voicePeerConnection";
import { VoiceQueue } from "./voiceQueue";
import { SignalBudget, VoiceSignaling } from "./voiceSignaling";
import type { SignalSigner, SignedSignal } from "./voiceSignaling";
import type { VoiceRoster } from "./voiceTrust";
import { matches, TrustFailure, VoiceFailure } from "./voiceTypes";
import type { IceConfiguration, VoiceAccount, VoiceLimits, VoicePeer } from "./voiceTypes";

interface SessionEvents {
  changed(): void;
  fail(error: unknown): void;
  write(body: string): boolean;
  refresh(): void;
  reconnect(): void;
  retryAfter(error: BrowserAuthError): void;
}

export type Phase = "connecting" | "reconnecting" | "active";

export class VoiceSession {
  readonly audio: VoiceAudio;
  readonly controller = new AbortController();
  readonly peers = new Map<string, VoicePeerConnection>();
  private readonly replay = new Map<string, { generation: string; last: number }>();
  private readonly pending: VoiceQueue<{ frame: SignedSignal; size: number }>;
  private credentials: IceConfiguration | undefined;
  private signaling: VoiceSignaling | undefined;
  private renewal: number | undefined;
  private deadline: number | undefined;
  private bindTimer: number | undefined;
  private renewing = false;
  private binding = false;
  private snapshot = false;
  phase: Phase = "connecting";
  participation: VoicePeer | undefined;
  callId: string | undefined;

  constructor(readonly groupId: string, id: string | undefined, private readonly account: VoiceAccount,
    private readonly api: VoiceApi, private readonly sign: SignalSigner, private readonly budget: SignalBudget,
    private readonly limits: VoiceLimits, readonly relayOnly: boolean, private readonly events: SessionEvents) {
    this.callId = id;
    this.pending = new VoiceQueue(Math.min(64, limits.queue_size), 512 * 1024);
    this.audio = new VoiceAudio(account.device_id, {
      changed: events.changed, stopped: () => events.fail(new VoiceFailure("Microphone disconnected. Rejoin to resume.")),
    });
    this.deadline = window.setTimeout(() => events.fail(new VoiceFailure("Microphone access timed out.")), 60_000);
  }

  get signal() { return this.controller.signal; }
  get bound() { return Boolean(this.signaling); }
  get awaitingBind() { return this.binding; }

  async capture() {
    await this.audio.capture(this.signal);
    this.signal.throwIfAborted();
    window.clearTimeout(this.deadline);
    this.deadline = undefined;
  }

  private timeLimit() {
    this.deadline ??= window.setTimeout(() => this.events.fail(new VoiceFailure(
      "Could not restore the voice connection. Join again when your connection is stable.")), this.limits.reconnect_seconds * 1000);
  }

  admit(id: string, peer: VoicePeer) {
    this.callId = id;
    this.participation = peer;
    if (!matches(this.account, peer)) throw new TrustFailure();
    this.timeLimit();
    this.bind();
  }

  private bind() {
    if (this.binding || this.bound || this.signal.aborted || !this.participation) return;
    this.binding = this.events.write(JSON.stringify({
      type: "voice.bind", call_id: this.callId, generation: this.participation.generation,
    }));
    if (this.binding) this.bindTimer = window.setTimeout(this.events.reconnect, 6500);
    else this.events.reconnect();
  }

  acknowledge(peer: VoicePeer) {
    if (!this.binding || !this.callId || this.signal.aborted) return;
    if (!matches(this.account, peer) || !peer.connected) {
      this.events.fail(new TrustFailure());
      return;
    }
    this.binding = false;
    window.clearTimeout(this.bindTimer);
    this.participation = peer;
    this.signaling = new VoiceSignaling(this.groupId, this.callId, peer, this.sign, this.events.write,
      this.budget, this.limits, this.relayOnly);
    this.events.refresh();
    if (!this.credentials || this.credentials.renewAt <= Date.now()) void this.renew();
  }

  private async renew(attempt = 0) {
    if (!this.callId || this.renewing || this.signal.aborted) return;
    this.renewing = true;
    window.clearTimeout(this.renewal);
    try {
      const next = await this.api.credentials(this.callId, this.relayOnly, this.signal);
      if (this.signal.aborted) return;
      this.credentials = next;
      for (const peer of this.peers.values()) peer.configure(next.config);
      this.renewal = window.setTimeout(() => void this.renew(), Math.max(1000, next.renewAt - Date.now()));
      if (!this.snapshot) this.events.refresh();
    } catch (error) {
      if (this.signal.aborted) return;
      const limited = error instanceof BrowserAuthError && error.status === 429;
      const transient = limited || error instanceof TypeError || (error instanceof DOMException && error.name === "TimeoutError")
        || (error instanceof BrowserAuthError && error.status >= 500);
      const delay = limited ? retryDelay(error) : 1000 * 2 ** attempt + Math.random() * 500;
      if (limited) this.events.retryAfter(error);
      if (transient && this.credentials && attempt < 4 && Date.now() + delay < this.credentials.expiresAt) {
        this.renewal = window.setTimeout(() => void this.renew(attempt + 1), delay);
      } else {
        this.events.fail(error);
      }
    } finally {
      this.renewing = false;
    }
  }

  reconcile(own: VoicePeer | null, participants: VoicePeer[], roster: VoiceRoster) {
    if (!this.participation || this.binding || this.signal.aborted) return;
    if (!own || !matches(own, this.account) || own.generation !== this.participation.generation) {
      throw new VoiceFailure("This participation ended or was replaced.");
    }
    if (!this.signaling) { this.bind(); return; }
    const local = participants.find((peer) => peer.device_id === this.account.device_id);
    if (!local || local.generation !== own.generation || !local.connected) {
      throw new VoiceFailure("This browser is no longer connected to the call.");
    }
    for (const [id, mark] of this.replay) {
      const peer = participants.find((p) => p.device_id === id && p.generation === mark.generation);
      if (!peer?.connected) this.drop(id, mark.generation);
      if (!peer) this.replay.delete(id);
    }
    if (!this.credentials || this.credentials.expiresAt <= Date.now()) return;
    this.phase = "active";
    this.snapshot = true;
    this.audio.suspend(false);
    window.clearTimeout(this.deadline);
    this.deadline = undefined;
    for (const remote of participants) {
      const id = remote.device_id;
      const identity = roster.get(id);
      if (!remote.connected || id === local.device_id || !identity || this.peers.has(id)) continue;
      if (remote.generation === local.generation) throw new TrustFailure();
      if (!this.replay.has(id)) this.replay.set(id, { generation: remote.generation, last: 0 });
      try {
        const peer = new VoicePeerConnection(remote, identity, this.account.device_id, this.signaling,
          this.credentials.config, this.audio, this.events.changed);
        this.peers.set(id, peer);
      } catch {
        throw new VoiceFailure("This browser could not set up a secure audio connection.");
      }
    }
    for (let item = this.pending.shift(); item; item = this.pending.shift()) {
      this.deliver(item.frame, item.size);
    }
  }

  private deliver(frame: SignedSignal, size: number) {
    const { sender_device_id, sender_generation } = frame.signal.context;
    const peer = this.peers.get(sender_device_id);
    const mark = this.replay.get(sender_device_id);
    if (!peer || mark?.generation !== sender_generation) return false;
    peer.receive(frame, size, mark);
    return true;
  }

  receive(frame: SignedSignal, size: number) {
    const ctx = frame.signal.context;
    if (this.signal.aborted || size > this.limits.frame_bytes || (!this.bound && !this.binding) || ctx.call_id !== this.callId
        || ctx.group_id !== this.groupId || ctx.recipient_device_id !== this.account.device_id
        || ctx.recipient_account_id !== this.account.account_id
        || (this.bound && ctx.recipient_generation !== this.participation?.generation)) return;
    if (!this.deliver(frame, size)) {
      // A ready notice and the first offer may race the HTTP snapshot. Nothing
      // from this queue is applied until both generations have been confirmed.
      if (!this.pending.push({ frame, size }, size)) this.events.reconnect();
    }
  }

  status(id: string): AudioStatus | undefined {
    return this.peers.get(id)?.status;
  }

  drop(id: string, generation: string) {
    const peer = this.peers.get(id);
    if (peer?.remote.generation !== generation) return;
    this.peers.delete(id);
    peer.close();
  }

  enableAudio() {
    this.audio.resume();
    for (const peer of this.peers.values()) if (peer.status === "blocked") peer.play();
  }

  restart() {
    for (const peer of this.peers.values()) peer.restart();
  }

  private reset() {
    this.signaling = undefined;
    this.snapshot = this.binding = false;
    window.clearTimeout(this.bindTimer);
    for (const peer of this.peers.values()) peer.close();
    this.peers.clear();
    this.replay.clear();
    this.pending.clear();
  }

  interrupt() {
    this.phase = "reconnecting";
    this.audio.suspend(true);
    this.reset();
    this.timeLimit();
  }

  close() {
    this.controller.abort();
    window.clearTimeout(this.deadline);
    window.clearTimeout(this.renewal);
    this.reset();
    this.audio.close();
    this.credentials = undefined;
  }
}

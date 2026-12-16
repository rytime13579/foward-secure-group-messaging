import { BrowserAuthError } from "../chat/browserAuth";
import type { ChatView } from "../chat/groupChat";
import type { LiveVoice } from "../chat/liveUpdates";
import { base64 } from "../chat/membershipCodec";
import { retryDelay, VoiceApi, voiceMessage } from "./voiceApi";
import { VoiceDirectory, VoiceRoom } from "./voiceDirectory";
import { VoiceRingtone } from "./voiceRingtone";
import { VoiceSession } from "./voiceSession";
import { bytes, SignalBudget, voiceEvent } from "./voiceSignaling";
import type { SignalSigner } from "./voiceSignaling";
import { TrustFailure, VoiceFailure } from "./voiceTypes";
import type { CallView, VoiceAccount, VoiceGroup, VoicePeer } from "./voiceTypes";

export class VoiceCallService implements LiveVoice {
  private readonly api = new VoiceApi();
  private readonly budget = new SignalBudget();
  private readonly listeners = new Set<() => void>();
  private version = 0;
  private disposed = false;
  private readonly ring = new VoiceRingtone((blocked) => { this.soundBlocked = blocked; this.notify(); });
  private write: ((body: string) => boolean) | undefined;
  private resetSocket: (() => void) | undefined;
  private leaving = false;
  private reserving = false;
  private leaveTimer: number | undefined;
  private lastHint = 0;
  readonly directory: VoiceDirectory;
  session: VoiceSession | undefined;
  owner: boolean | undefined;
  soundBlocked = false;
  relayOnly = false;
  error = "";

  constructor(readonly self: VoiceAccount, private readonly sign: SignalSigner, private readonly sessionEnded: () => void) {
    this.directory = new VoiceDirectory(this.api, self, {
      changed: () => this.changed(),
      refreshed: (room) => this.reconcile(room),
      lost: (id) => { if (this.session?.groupId === id) this.finish(true); },
      membership: (group) => this.membership(group),
      failure: (room, error) => this.failedRead(room, error),
    });
  }

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  snapshot = () => this.version;

  private notify() {
    if (this.disposed) return;
    this.version++;
    for (const listener of this.listeners) listener();
  }

  private changed() {
    if (this.disposed) return;
    this.ring.setPending(this.incoming.length > 0);
    this.notify();
  }

  update(groups: ChatView["groups"], selected: string | undefined) {
    this.directory.update(groups, selected);
  }

  get incoming() {
    const result: { room: VoiceRoom; call: CallView }[] = [];
    if (!this.owner || !this.directory.online) return result;
    for (const room of this.directory.rooms.values()) {
      if (!room.ready) continue;
      for (const call of room.calls) {
        if (!call.participation && !call.dismissed && !room.quiet.has(call.call_id)
            && call.creator_device_id !== this.self.device_id && this.session?.callId !== call.call_id) {
          result.push({ room, call });
          if (result.length === 8) return result;
        }
      }
    }
    return result;
  }

  canEnter(room: VoiceRoom, call?: CallView) {
    return Boolean(this.owner && this.directory.online && !this.directory.limited && room.ready && !this.leaving && !this.reserving
      && !this.session && (!call || call.participation || call.participant_count < call.participant_limit));
  }

  connected(write: (body: string) => boolean, reset: () => void) {
    if (this.disposed) return;
    this.write = write;
    this.resetSocket = reset;
    this.directory.connect();
  }

  disconnected() {
    if (!this.write) return;
    this.write = this.resetSocket = undefined;
    this.directory.disconnect();
    if (this.session?.participation) this.session.interrupt();
    else if (this.session) this.finish(true);
    this.changed();
  }

  sync(heartbeat: boolean) { this.directory.hint(heartbeat); }

  networkChanged() {
    this.sync(true);
    this.session?.restart();
  }

  private membership(group: VoiceGroup) {
    const session = this.session;
    const room = this.directory.rooms.get(group.id);
    if (!room || session?.groupId !== group.id) return;
    for (const [id, peer] of session.peers) {
      const key = group.signingKeys.get(id);
      const trusted = room.roster.get(id);
      if (!key) session.drop(id, peer.remote.generation);
      else if (!trusted || base64(key) !== base64(trusted.signingPublicKey)) {
        this.fail(new TrustFailure());
        return;
      }
    }
  }

  private reconcile(room: VoiceRoom) {
    const session = this.session;
    if (!session?.participation || session.groupId !== room.group.id || !session.callId) return;
    const current = room.calls.find((call) => call.call_id === session.callId);
    if (!current?.participation) {
      this.finish(false);
      return;
    }
    session.reconcile(current.participation, room.participants.get(session.callId) ?? [], room.roster);
  }

  private failedRead(room: VoiceRoom, error: unknown) {
    if (error instanceof BrowserAuthError && error.status === 401) { this.expire(); return; }
    if (this.session?.groupId === room.group.id) {
      if (error instanceof VoiceFailure || (error instanceof BrowserAuthError && [403, 404, 409].includes(error.status))) {
        this.fail(error);
      } else if (room.failures >= 2 && this.session.bound) {
        this.resetSocket?.();
      }
    }
    if (room.group.id === this.directory.selected && !room.ready) this.error = voiceMessage(error);
  }

  message(body: string) {
    if (this.disposed || !this.directory.online) return;
    const event = voiceEvent(body);
    const session = this.session;
    if (!event) {
      if (Date.now() - this.lastHint > 2000) { this.lastHint = Date.now(); this.sync(false); }
      return;
    }
    if ("signal" in event) { session?.receive(event, bytes(body)); return; }
    if (event.type === "voice.bound") {
      if (session && event.call_id === session.callId) session.acknowledge(event.participant);
      return;
    }
    if (event.type === "voice.error") {
      if (event.code === "rate_limited") {
        const error = new BrowserAuthError(429, "");
        this.directory.pause(error);
        if (session) this.fail(error);
      } else if (session?.awaitingBind) {
        this.fail(new VoiceFailure("The call could not be bound to this browser. Join again."));
      }
      this.sync(false);
      return;
    }
    const room = this.directory.rooms.get(event.group_id);
    if (!room) return;
    const local = session?.callId === event.call_id && session.groupId === event.group_id ? session : undefined;
    if (event.type === "voice.call.ended") {
      room.forget(event.call_id);
      if (local) this.finish(false);
    } else if ("generation" in event) {
      if (event.device_id === this.self.device_id && local?.participation?.generation === event.generation) {
        this.finish(false);
      } else local?.drop(event.device_id, event.generation);
      const peers = room.participants.get(event.call_id);
      if (peers) room.participants.set(event.call_id, peers.filter((p) =>
        p.device_id !== event.device_id || p.generation !== event.generation));
    } else if ("participant" in event && local && event.type === "voice.participant.reconnected") {
      const old = local.peers.get(event.participant.device_id);
      if (old && old.remote.generation !== event.participant.generation) {
        local.drop(old.remote.device_id, old.remote.generation);
      }
    }
    // Notices never grant membership, identify a caller or create a peer.
    this.directory.refresh(room, true, 45);
    this.changed();
  }

  async enter(room: VoiceRoom, call?: CallView, slot = 1) {
    if (!this.canEnter(room, call) || (call && !room.calls.includes(call))) return false;
    this.error = "";
    const session: VoiceSession = new VoiceSession(room.group.id, call?.call_id, this.self, this.api, this.sign,
      this.budget, room.limits, this.relayOnly, {
        changed: () => { if (this.session === session) this.notify(); },
        fail: (error) => { if (this.session === session) this.fail(error); },
        write: (body) => this.session === session && Boolean(this.write?.(body)),
        refresh: () => { if (this.session === session) this.directory.refresh(room, true); },
        reconnect: () => { if (this.session === session) this.resetSocket?.(); },
        retryAfter: (error) => this.directory.pause(error),
      });
    this.session = session;
    this.directory.participating = room.group.id;
    if (call) room.quiet.add(call.call_id);
    this.changed();
    try {
      await session.capture();
      await this.directory.authorize(room, session.signal);
      session.signal.throwIfAborted();
      this.reserving = true;
      const result = call ?? await this.api.start(room.group.id, slot);
      const peer = call ? await this.api.join(call.call_id) : result.participation;
      if (!peer) throw new VoiceFailure("No voice participation was reserved.");
      if (this.session !== session) {
        this.release(result.call_id, peer);
        return false;
      }
      room.calls = [...room.calls.filter((item) => item.call_id !== result.call_id),
        { ...result, participation: peer, dismissed: false }].sort((a, b) => a.slot - b.slot);
      room.participants.set(result.call_id,
        [...(room.participants.get(result.call_id) ?? []).filter((p) => p.device_id !== this.self.device_id), peer]);
      room.revision++;
      session.admit(result.call_id, peer);
      this.changed();
      return true;
    } catch (error) {
      if (this.session === session) this.fail(error);
      return false;
    } finally {
      this.reserving = false;
      this.notify();
    }
  }

  async decline(room: VoiceRoom, id: string) {
    if (room.quiet.has(id)) return;
    room.quiet.add(id);
    this.changed();
    try {
      await this.api.decline(id);
    } catch (error) {
      if (this.disposed) return;
      this.report(error);
      this.directory.refresh(room, true);
    }
  }

  private report(error: unknown) {
    if (error instanceof BrowserAuthError) {
      if (error.status === 401) { this.expire(); return; }
      if (error.status === 429) this.directory.pause(error);
    }
    this.error = voiceMessage(error);
    this.notify();
  }

  private fail(error: unknown) {
    this.finish(true);
    this.report(error);
  }

  private release(id: string, peer: VoicePeer, attempt = 0) {
    this.leaving = true;
    const done = () => {
      this.leaving = false;
      this.sync(false);
      this.notify();
    };
    void this.api.leave(id, peer.generation).then(done, (error: unknown) => {
      if (this.disposed) return;
      if (error instanceof BrowserAuthError && error.status === 401) { this.expire(); return; }
      const limited = error instanceof BrowserAuthError && error.status === 429;
      if (attempt < 3 && (limited || !(error instanceof BrowserAuthError) || error.status >= 500)) {
        const delay = limited ? retryDelay(error) : 500 * 2 ** attempt + Math.random() * 200;
        this.leaveTimer = window.setTimeout(() => this.release(id, peer, attempt + 1), delay);
      } else done();
    });
  }

  private finish(leave: boolean) {
    const session = this.session;
    if (!session) return;
    const { callId, participation } = session;
    this.session = undefined;
    this.directory.participating = undefined;
    session.close();
    if (leave && callId && participation) this.release(callId, participation);
    const room = this.directory.rooms.get(session.groupId);
    if (room) {
      if (callId && room.calls.some((call) => call.call_id === callId)) room.quiet.add(callId);
      this.directory.refresh(room, true);
    }
    this.changed();
  }

  leave() { this.finish(true); }
  mute() { this.session?.audio.mute(); }
  enableSounds() { this.ring.enable(); this.session?.enableAudio(); }
  clearError() { this.error = ""; this.notify(); }
  privacy(relay: boolean) {
    if (!this.session) this.relayOnly = relay;
    this.notify();
  }

  private expire() {
    if (this.disposed) return;
    this.dispose();
    this.sessionEnded();
  }

  dispose() {
    this.disposed = true;
    window.clearTimeout(this.leaveTimer);
    this.directory.disconnect();
    this.finish(true);
    this.ring.stop();
    this.listeners.clear();
  }
}

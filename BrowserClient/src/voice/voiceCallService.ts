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
import { matches, TrustFailure, VoiceFailure } from "./voiceTypes";
import type { CallView, VoiceAccount, VoiceGroup, VoicePeer } from "./voiceTypes";

export class VoiceCallService implements LiveVoice {
  private readonly api = new VoiceApi();
  private readonly budget = new SignalBudget();
  private readonly listeners = new Set<() => void>();
  private version = 0;
  private disposed = false;
  private readonly ring = new VoiceRingtone((blocked) => { this.soundBlocked = blocked; this.notify(); });
  private write: ((body: string, queueLimit: number) => boolean) | undefined;
  private resetSocket: (() => void) | undefined;
  // Normally a single generation. An in-flight rebind can rotate it while
  // we're leaving, in which case both precise generations must be released.
  private readonly releases = new Map<string, number | undefined>();
  private entering: VoiceSession | undefined;
  private cancelledBind: { callId: string; generation: string; timer: number } | undefined;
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
      verified: (room, roster) => {
        const session = this.session;
        if (session?.groupId !== room.group.id) return;
        for (const [id, peer] of session.peers) {
          if (!roster.has(id)) session.drop(id, peer.remote.generation);
        }
      },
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

  setOwner(owner: boolean) {
    this.owner = owner;
    try {
      this.relayOnly = localStorage.getItem("voice-relay:" + this.self.device_id) === "true";
    } catch {
      // If the saved privacy preference cannot be read, require the relay.
      this.relayOnly = true;
    }
    this.notify();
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
    return Boolean(this.owner && this.directory.online && !this.directory.limited && room.ready
      && this.directory.rooms.get(room.group.id) === room
      && !this.releases.size && !this.cancelledBind && !this.entering
      && !this.session && (!call || call.participation || call.participant_count < call.participant_limit));
  }

  selectCall(room: VoiceRoom, id: string) {
    room.selection = id;
    this.directory.refresh(room, true);
    this.notify();
  }

  connected(write: (body: string, queueLimit: number) => boolean, reset: () => void) {
    if (this.disposed) return;
    this.write = write;
    this.resetSocket = reset;
    this.directory.connect();
  }

  disconnected() {
    if (!this.write) return;
    this.write = this.resetSocket = undefined;
    this.clearCancelledBind();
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
    if (!room.ready) room.notice = voiceMessage(error);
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
      if (this.cancelledBind?.callId === event.call_id && matches(this.self, event.participant)) {
        if (event.participant.generation !== this.cancelledBind.generation) this.release(event.call_id, event.participant);
        this.clearCancelledBind();
        this.notify();
      } else if (session && event.call_id === session.callId) session.acknowledge(event.participant);
      return;
    }
    if (event.type === "voice.error") {
      this.clearCancelledBind();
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
    if (!call && (slot < 1 || slot > room.limit || room.calls.some((item) => item.slot === slot))) return false;
    this.error = "";
    const session: VoiceSession = new VoiceSession(room.group.id, call?.call_id, this.self, this.api, this.sign,
      this.budget, room.limits, this.relayOnly, {
        changed: () => { if (this.session === session) this.notify(); },
        fail: (error) => { if (this.session === session) this.fail(error); },
        write: (body) => this.session === session && Boolean(this.write?.(body, room.limits.queue_size)),
        refresh: () => { if (this.session === session) this.directory.refresh(room, true); },
        reconnect: () => { if (this.session === session) this.resetSocket?.(); },
        retryAfter: (error) => this.directory.pause(error),
      });
    // A native permission prompt cannot be aborted. Keep the action locked
    // until its promise settles and any late stream has been stopped.
    this.session = this.entering = session;
    this.directory.participating = room.group.id;
    if (call) room.quiet.add(call.call_id);
    this.changed();
    let requested = false;
    try {
      await session.capture();
      await this.directory.authorize(room, session.signal);
      session.signal.throwIfAborted();
      requested = true;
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
      room.selection = result.call_id;
      session.admit(result.call_id, peer);
      this.changed();
      return true;
    } catch (error) {
      if (this.session === session) this.fail(error);
      if (requested && !session.participation && !this.disposed
          && (!(error instanceof BrowserAuthError) || error.status >= 500)) {
        // The POST may have committed just before the response was lost.
        // Never take over a connected device or a different slot.
        await this.releaseReservation(room.group.id, call?.call_id, slot);
      }
      return false;
    } finally {
      if (this.entering === session) this.entering = undefined;
      this.notify();
    }
  }

  private async releaseReservation(groupId: string, callId: string | undefined, slot: number) {
    try {
      const active = await this.api.active(groupId, AbortSignal.timeout(5000));
      const target = active.calls.find((c) => callId ? c.call_id === callId : c.slot === slot);
      const peer = target?.participation;
      if (target && peer && !peer.connected && matches(this.self, peer)) this.release(target.call_id, peer);
    } catch (error) {
      // A still-unreachable unbound lease will expire at the server's grace deadline.
      if (!this.disposed) this.report(error);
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
    if (!attempt && this.releases.has(peer.generation)) return;
    this.releases.set(peer.generation, undefined);
    const done = () => {
      this.releases.delete(peer.generation);
      if (this.disposed) return;
      this.sync(false);
      this.notify();
    };
    void this.api.leave(id, peer.generation).then(done, (error: unknown) => {
      if (this.disposed) return;
      if (error instanceof BrowserAuthError && error.status === 401) { this.expire(); return; }
      const limited = error instanceof BrowserAuthError && error.status === 429;
      if (limited) this.directory.pause(error);
      if (attempt < 3 && (limited || !(error instanceof BrowserAuthError) || error.status >= 500)) {
        const delay = limited ? retryDelay(error) : 500 * 2 ** attempt + Math.random() * 200;
        this.releases.set(peer.generation, window.setTimeout(() => this.release(id, peer, attempt + 1), delay));
      } else {
        // A socket whose leave never made it to the server must not renew
        // an abandoned generation through its ordinary presence heartbeat.
        if (limited || !(error instanceof BrowserAuthError) || error.status >= 500) this.resetSocket?.();
        done();
      }
    });
  }

  private clearCancelledBind() {
    window.clearTimeout(this.cancelledBind?.timer);
    this.cancelledBind = undefined;
  }

  private finish(leave: boolean) {
    const session = this.session;
    if (!session) return;
    const { callId, participation } = session;
    if (leave && !this.disposed && session.awaitingBind && callId && participation) {
      const timer = window.setTimeout(() => this.resetSocket?.(), 6500);
      this.cancelledBind = { callId, generation: participation.generation, timer };
    }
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
  clearError() {
    this.error = "";
    const room = this.directory.selected && this.directory.rooms.get(this.directory.selected);
    if (room) room.notice = "";
    this.notify();
  }
  privacy(relay: boolean) {
    if (this.session || !this.owner) return;
    this.relayOnly = relay;
    try {
      localStorage.setItem("voice-relay:" + this.self.device_id, String(relay));
    } catch {
      this.error = "This privacy setting could only be applied to the current tab.";
    }
    this.notify();
  }

  private expire() {
    if (this.disposed) return;
    this.dispose();
    this.sessionEnded();
  }

  dispose() {
    if (this.disposed) return;
    this.disposed = true;
    this.clearCancelledBind();
    for (const timer of this.releases.values()) window.clearTimeout(timer);
    this.directory.disconnect();
    this.finish(true);
    this.ring.stop();
    this.listeners.clear();
  }
}

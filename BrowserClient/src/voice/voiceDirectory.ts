import { BrowserAuthError } from "../chat/browserAuth";
import type { ChatView } from "../chat/groupChat";
import { retryDelay, VoiceApi } from "./voiceApi";
import { verifiedParticipants, verifyRoster } from "./voiceTrust";
import type { VoiceRoster } from "./voiceTrust";
import { defaultLimits, matches, TrustFailure, VoiceFailure } from "./voiceTypes";
import type { CallView, VoiceAccount, VoiceGroup, VoicePeer } from "./voiceTypes";

export class VoiceRoom {
  ready = false;
  calls: CallView[] = [];
  limit = 1;
  limits = defaultLimits;
  participants = new Map<string, VoicePeer[]>();
  roster: VoiceRoster = new Map();
  readonly quiet = new Set<string>();
  revision = 0;
  due = Infinity;
  lastRead = 0;
  failures = 0;
  notice = "";
  request: AbortController | undefined;
  selection: string | undefined;

  constructor(public group: VoiceGroup) {}

  get target() {
    return this.targetFor(this.calls);
  }

  targetFor(calls: CallView[]) {
    return calls.find((call) => call.call_id === this.selection)
      ?? calls.find((call) => call.participation)
      ?? calls.find((call) => call.participant_count < call.participant_limit)
      ?? calls[0];
  }

  forget(id: string) {
    this.calls = this.calls.filter((call) => call.call_id !== id);
    this.participants.delete(id);
    this.quiet.delete(id);
  }

  clear() {
    this.ready = false;
    this.calls = [];
    this.participants.clear();
    this.quiet.clear();
    this.roster = new Map();
  }
}

interface DirectoryEvents {
  changed(): void;
  refreshed(room: VoiceRoom): void;
  lost(groupId: string): void;
  failure(room: VoiceRoom, error: unknown): void;
  membership(group: VoiceGroup): void;
  verified(room: VoiceRoom, roster: VoiceRoster): void;
}

// At most three groups read concurrently. A refresh requested while a read is
// running occupies just a due time, never an unbounded chain of promises.
export class VoiceDirectory {
  readonly rooms = new Map<string, VoiceRoom>();
  online = false;
  selected: string | undefined;
  participating: string | undefined;
  private timer: number | undefined;
  private running = 0;
  private nextAllowed = 0;
  private cursor = 0;
  private readMinute = -1;
  private reads = 0;
  private actionLimit = defaultLimits.actions_per_minute;

  constructor(private readonly api: VoiceApi, private readonly self: VoiceAccount,
    private readonly events: DirectoryEvents) {}

  get limited() { return Date.now() < this.nextAllowed; }

  update(groups: ChatView["groups"], selected: string | undefined) {
    const current = new Set<string>();
    for (const { id, name, epoch, policy, signingKeys, waiting } of groups) {
      if (epoch === null || waiting || !policy || !signingKeys?.has(this.self.device_id)) continue;
      current.add(id);
      const next = { id, name, epoch, policy, signingKeys };
      const room = this.rooms.get(id);
      if (!room) {
        const added = new VoiceRoom(next);
        this.rooms.set(id, added);
        this.refresh(added);
      } else {
        const changed = room.group.epoch !== epoch;
        room.group = next;
        this.events.membership(next);
        if (changed) this.refresh(room, true);
      }
    }
    for (const [id, room] of this.rooms) {
      if (!current.has(id)) {
        this.rooms.delete(id);
        room.request?.abort();
        this.events.lost(id);
      }
    }
    if (this.selected !== selected) {
      this.selected = selected;
      for (const [id, room] of this.rooms) {
        if (id === selected) this.refresh(room);
        else if (id !== this.participating) room.participants.clear();
      }
    }
    this.events.changed();
  }

  connect() {
    this.online = true;
    for (const room of this.rooms.values()) room.due = 0;
    this.schedule();
    this.events.changed();
  }

  disconnect() {
    this.online = false;
    window.clearTimeout(this.timer);
    for (const room of this.rooms.values()) {
      room.request?.abort();
      room.ready = false;
      room.participants.clear();
    }
    this.events.changed();
  }

  hint(heartbeat: boolean) {
    const rooms = [...this.rooms.values()];
    // Bound background traffic even for accounts that belong to many groups.
    const extra = heartbeat ? rooms[this.cursor++ % Math.max(1, rooms.length)] : undefined;
    for (const room of rooms) {
      const id = room.group.id;
      if (id !== this.participating && id !== this.selected && room !== extra && !(heartbeat && room.calls.length)) continue;
      const interval = Math.max(2000, 240_000 / room.limits.actions_per_minute);
      this.refresh(room, false, Math.max(0, room.lastRead + interval - Date.now()));
    }
  }

  pause(error: BrowserAuthError) {
    this.nextAllowed = Math.max(this.nextAllowed, Date.now() + retryDelay(error));
    this.schedule();
    this.events.changed();
  }

  refresh(room: VoiceRoom, invalidate = false, delay = 0) {
    if (invalidate) room.revision++;
    room.due = Math.min(room.due, Date.now() + delay);
    this.schedule();
  }

  private schedule() {
    window.clearTimeout(this.timer);
    if (!this.online || this.running >= 3) return;
    let next = this.limited ? this.nextAllowed : Infinity;
    for (const room of this.rooms.values()) if (!room.request) next = Math.min(next, room.due);
    if (!Number.isFinite(next)) return;
    const delay = Math.max(0, next - Date.now(), this.nextAllowed - Date.now());
    this.timer = window.setTimeout(() => this.flush(), Math.min(2_147_483_647, delay));
  }

  private flush() {
    if (!this.online) return;
    if (this.nextAllowed && !this.limited) {
      this.nextAllowed = 0;
      this.events.changed();
    }
    const minute = Math.floor(Date.now() / 60_000);
    if (minute > this.readMinute) {
      this.readMinute = minute;
      this.reads = 0;
    }
    const priority = (id: string) => id === this.participating ? 0 : id === this.selected ? 1 : 2;
    for (const room of [...this.rooms.values()].sort((a, b) => priority(a.group.id) - priority(b.group.id))) {
      if (this.running >= 3 || this.limited) break;
      if (room.request || room.due > Date.now()) continue;
      // Reserve part of the account's minute for binds, credentials and
      // interactive actions. Background discovery must not starve a call.
      const share = priority(room.group.id) === 2 ? 0.5 : 0.8;
      if (this.reads >= Math.max(1, Math.floor(share * this.actionLimit))) {
        room.due = (minute + 1) * 60_000 + Math.random() * 500;
        continue;
      }
      room.due = Infinity;
      room.lastRead = Date.now();
      this.running++;
      const controller = room.request = new AbortController();
      void this.read(room, controller.signal).finally(() => {
        this.running--;
        room.request = undefined;
        this.schedule();
      });
    }
    this.schedule();
  }

  private async read(room: VoiceRoom, signal: AbortSignal) {
    const { group, revision } = room;
    const stale = () => signal.aborted || room.revision !== revision;
    try {
      this.reads++;
      const active = await this.api.active(group.id, signal);
      if (stale()) return;
      this.actionLimit = active.limits.actions_per_minute;
      const visible = this.selected === group.id || this.participating === group.id;
      let roster = room.roster;
      if (visible || active.calls.length) {
        const current = await this.api.roster(group.id, signal);
        if (stale()) return;
        roster = verifyRoster(group, this.self, current, room.roster);
        this.events.verified(room, roster);
      }
      const participants = new Map<string, VoicePeer[]>();
      const remaining: CallView[] = [];
      const target = room.targetFor(active.calls);
      for (const call of active.calls) {
        if (call.participation && !matches(call.participation, this.self)) throw new TrustFailure();
        if (visible && (call.participation || (this.selected === group.id && call === target))) {
          try {
            this.reads++;
            const peers = await this.api.participants(call.call_id, signal);
            if (stale()) return;
            participants.set(call.call_id, verifiedParticipants(peers, roster));
          } catch (error) {
            if (stale()) return;
            // A different slot may end between active and participants. Do
            // not tear down a healthy session in the same group as a result.
            if (!(error instanceof BrowserAuthError && [404, 409].includes(error.status))) throw error;
            this.refresh(room, false, 250);
            continue;
          }
        }
        remaining.push(call);
      }
      room.calls = remaining;
      room.participants = participants;
      room.limit = active.call_limit;
      room.limits = active.limits;
      room.roster = roster;
      room.ready = true;
      for (const id of room.quiet) if (!room.calls.some((call) => call.call_id === id)) room.quiet.delete(id);
      this.events.refreshed(room);
      room.failures = 0;
      room.notice = "";
    } catch (error) {
      if (stale()) return;
      const status = error instanceof BrowserAuthError ? error.status : 0;
      if (status === 429 && error instanceof BrowserAuthError) this.pause(error);
      if (status === 401 || status === 403 || error instanceof TrustFailure) {
        room.clear();
        this.events.lost(group.id);
      } else {
        room.failures++;
        // Do not ring indefinitely for an old snapshot if HTTP verification
        // fails while the shared live socket is still delivering heartbeats.
        if (status === 404 || status === 409 || room.failures >= 2) room.ready = false;
        if (room.failures <= 5) this.refresh(room, false, Math.min(15_000, 500 * 2 ** room.failures) + Math.random() * 300);
      }
      this.events.failure(room, error);
    }
    this.events.changed();
  }

  async authorize(room: VoiceRoom, signal: AbortSignal) {
    if (!this.online || !room.ready || this.rooms.get(room.group.id) !== room || this.limited) {
      throw new VoiceFailure("Voice is reconnecting. Please try again shortly.");
    }
    const current = await this.api.roster(room.group.id, signal);
    signal.throwIfAborted();
    room.roster = verifyRoster(room.group, this.self, current, room.roster);
  }
}

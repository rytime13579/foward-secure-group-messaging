import { verifyVoiceSignal, voiceConnectionId, voiceSigningBytes } from "discord2-security-ts";
import type { VoiceContext, VoiceSignal } from "discord2-security-ts";
import { base64, unbase64 } from "../chat/membershipCodec";
import { validPayload } from "./voiceProfile";
import { record, uuid, VoiceFailure, voicePeer } from "./voiceTypes";
import type { VoiceIdentity, VoiceLimits, VoicePeer } from "./voiceTypes";

export interface SignedSignal {
  signal: VoiceSignal;
  signature: string;
}

export type VoiceEvent = SignedSignal
  | { type: "voice.bound"; call_id: string; participant: VoicePeer }
  | { type: "voice.error"; code: "rejected" | "rate_limited" }
  | { type: "voice.call.started" | "voice.call.ended"; group_id: string; call_id: string }
  | { type: "voice.participant.left" | "voice.participant.removed"; group_id: string; call_id: string;
      device_id: string; generation: string }
  | { type: "voice.participant.ready" | "voice.participant.joined" | "voice.participant.reconnected";
      group_id: string; call_id: string; participant: VoicePeer };

export const bytes = (value: string) => new TextEncoder().encode(value).byteLength;
const seconds = () => Math.floor(Date.now() / 1000);

function signalShape(signal: unknown): signal is VoiceSignal {
  if (!record(signal) || !record(signal.context) || !record(signal.payload)) return false;
  // SecurityTS checks exact keys, UUIDs, safe integers, connection ID and payload
  // before constructing the canonical signing input.
  return signal.version === 1 && typeof signal.type === "string" && typeof signal.negotiation_id === "string"
    && typeof signal.issued_at === "number" && typeof signal.sequence === "number"
    && Object.values(signal.context).every((v) => typeof v === "string")
    && Object.values(signal.payload).every((v) => v === null || typeof v === "string" || typeof v === "number");
}

// Count JSON object delimiters outside strings. JSON.parse otherwise accepts
// repeated properties and silently discards one of the signed field values.
function fieldCount(body: string) {
  let count = 0;
  let quoted = false;
  for (let i = 0; i < body.length; i++) {
    if (quoted && body[i] === "\\") i++;
    else if (body[i] === '"') quoted = !quoted;
    else if (!quoted && body[i] === ":") count++;
  }
  return count;
}

export function voiceEvent(body: string): VoiceEvent | undefined {
  if (body.length > 65536 || bytes(body) > 65536) return;
  try {
    const value: unknown = JSON.parse(body);
    if (!record(value)) return;
    const { signal, signature, type, call_id, group_id, participant, device_id, generation, code } = value;
    if (signalShape(signal) && typeof signature === "string" && /^[A-Za-z0-9+/]{86}==$/.test(signature)
        && Object.keys(value).length === 2 && fieldCount(body) === 18 + Object.keys(signal.payload).length) {
      voiceSigningBytes(signal);
      return { signal, signature };
    }
    if (type === "voice.error" && (code === "rate_limited" || code === "rejected")) return { type, code };
    if (!uuid(call_id)) return;
    if (type === "voice.bound" && voicePeer(participant)) return { type, call_id, participant };
    if (typeof group_id !== "string" || !group_id || bytes(group_id) > 512) return;
    if (type === "voice.call.started" || type === "voice.call.ended") return { type, call_id, group_id };
    if ((type === "voice.participant.left" || type === "voice.participant.removed")
        && typeof device_id === "string" && uuid(generation)) return { type, call_id, group_id, device_id, generation };
    if ((type === "voice.participant.joined" || type === "voice.participant.ready"
        || type === "voice.participant.reconnected") && voicePeer(participant)) {
      return { type, call_id, group_id, participant };
    }
  } catch {
    // Malformed or noncanonical signal. Do not put untrusted frames in logs.
  }
}

function context(group_id: string, call_id: string, sender: VoicePeer, recipient: VoicePeer): VoiceContext {
  return { group_id, call_id, sender_account_id: sender.account_id, sender_device_id: sender.device_id,
    sender_generation: sender.generation, recipient_account_id: recipient.account_id,
    recipient_device_id: recipient.device_id, recipient_generation: recipient.generation,
    connection_id: voiceConnectionId(sender.generation, recipient.generation) };
}

export class SignalBudget {
  private window = -1;
  private count = 0;
  private size = 0;

  charge(length: number, limits: VoiceLimits) {
    const minute = Math.floor(Date.now() / 60_000);
    if (minute > this.window) {
      this.window = minute;
      this.count = this.size = 0;
    }
    if (length > limits.frame_bytes || this.count >= limits.signals_per_minute
        || this.size + length > limits.signal_bytes_per_minute) return false;
    this.count++;
    this.size += length;
    return true;
  }
}

export type SignalSigner = (signal: VoiceSignal) => Uint8Array;

// One instance per bound sending generation, shared across the whole mesh.
// Signing and socket.send are synchronous, so there is no async reordering
// window between allocating a sequence number and handing off a frame.
export class VoiceSignaling {
  private sequence = 0;

  constructor(private readonly groupId: string, private readonly callId: string, private readonly self: VoicePeer,
    private readonly sign: SignalSigner, private readonly write: (body: string) => boolean,
    private readonly budget: SignalBudget, readonly limits: VoiceLimits, readonly relayOnly: boolean) {}

  send(remote: VoicePeer, type: VoiceSignal["type"], negotiation_id: string, payload: VoiceSignal["payload"]) {
    if (!validPayload(type, payload, this.limits, this.relayOnly)) throw new VoiceFailure("Unsupported audio profile.");
    const signal: VoiceSignal = { version: 1, type, context: context(this.groupId, this.callId, this.self, remote),
      negotiation_id, payload, sequence: ++this.sequence, issued_at: seconds() };
    const frame = JSON.stringify({ signal, signature: base64(this.sign(signal)) });
    // PostgreSQL relays the server's ASCII-escaped compact JSON.
    const length = frame.replace(/[^\x00-\x7f]/g, "......").length;
    if (!this.budget.charge(length, this.limits) || !this.write(frame)) {
      throw new VoiceFailure("Voice signaling is busy. Reconnecting…");
    }
  }

  verify(frame: SignedSignal, remote: VoicePeer, identity: VoiceIdentity, lastSequence: number) {
    const { signal, signature } = frame;
    if (remote.generation === this.self.generation || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) return false;
    const raw = unbase64(signature);
    return base64(raw) === signature
      && verifyVoiceSignal(signal, raw, identity, context(this.groupId, this.callId, remote, this.self), lastSequence, seconds())
      && validPayload(signal.type, signal.payload, this.limits);
  }
}

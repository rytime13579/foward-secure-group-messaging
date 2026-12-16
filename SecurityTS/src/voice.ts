/** Wire names intentionally match SecurityPY and the live socket. */
import { bytesToHex, concatBytes, equalBytes, utf8 } from "./internal/bytes.ts";
import type { Bytes } from "./internal/bytes.ts";
import { sha256, verifyEd25519 } from "./internal/crypto.ts";
import type { TrustedIdentity } from "./internal/groupServices/keyServices/keyPackageService.ts";
import { encodePythonJson } from "./internal/pythonJson.ts";

export type VoiceContext = Readonly<{
  group_id: string;
  call_id: string;
  sender_account_id: string;
  sender_device_id: string;
  sender_generation: string;
  recipient_account_id: string;
  recipient_device_id: string;
  recipient_generation: string;
  connection_id: string;
}>;

export type VoiceSignal = Readonly<{
  version: 1;
  type: "voice.signal.offer" | "voice.signal.answer" | "voice.signal.ice_candidate"
    | "voice.signal.ice_complete" | "voice.signal.restart";
  context: VoiceContext;
  negotiation_id: string;
  sequence: number;
  issued_at: number;
  payload: Readonly<Record<string, string | number | null>>;
}>;

function uuid(value: unknown): boolean {
  return typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);
}

export function voiceConnectionId(firstGeneration: string, secondGeneration: string): string {
  if (firstGeneration === secondGeneration || !uuid(firstGeneration) || !uuid(secondGeneration)) {
    throw new Error("Invalid voice generations");
  }
  const pair = [firstGeneration, secondGeneration].sort().join("\0");
  return bytesToHex(sha256(utf8("6200 voice peer v1\0" + pair)));
}

function exactKeys(value: object, keys: string[]): boolean {
  return (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function text(value: unknown, limit: number): boolean {
  return typeof value === "string" && value.length > 0 && utf8(value).length <= limit && !value.includes("\0");
}

function validPayload({ type, payload: data }: VoiceSignal): boolean {
  if (type === "voice.signal.offer" || type === "voice.signal.answer") {
    return exactKeys(data, ["sdp"]) && text(data.sdp, 49152);
  }
  if (type === "voice.signal.ice_candidate") {
    return exactKeys(data, ["candidate", "sdpMid", "sdpMLineIndex", "usernameFragment"])
      && text(data.candidate, 2048) && (data.sdpMid === null || text(data.sdpMid, 64))
      && data.sdpMLineIndex === 0 && (data.usernameFragment === null || text(data.usernameFragment, 256));
  }
  return (type === "voice.signal.ice_complete" || type === "voice.signal.restart") && exactKeys(data, []);
}

export function voiceSigningBytes(signal: VoiceSignal): Bytes {
  const c = signal.context;
  if (!exactKeys(signal, ["version", "type", "context", "negotiation_id", "sequence", "issued_at", "payload"])
      || !exactKeys(c, ["group_id", "call_id", "sender_account_id", "sender_device_id", "sender_generation",
        "recipient_account_id", "recipient_device_id", "recipient_generation", "connection_id"])
      || signal.version !== 1 || ![signal.issued_at, signal.sequence].every(n => Number.isSafeInteger(n) && n >= 1)
      || !text(c.group_id, 512) || !text(c.sender_device_id, 128) || !text(c.recipient_device_id, 128)
      || c.sender_device_id === c.recipient_device_id
      || ![c.call_id, c.sender_account_id, c.recipient_account_id, signal.negotiation_id].every(uuid)
      || c.connection_id !== voiceConnectionId(c.sender_generation, c.recipient_generation) || !validPayload(signal)) {
    throw new Error("Invalid voice signal");
  }
  return concatBytes(utf8("6200 voice signal v1\0"), encodePythonJson(signal));
}

/** Use locally trusted context. Advance the high-water mark only after successful verification. */
export function verifyVoiceSignal(signal: VoiceSignal, signature: Bytes, identity: TrustedIdentity,
  expected: VoiceContext, lastSequence: number, now: number): boolean {
  try {
    return Number.isSafeInteger(lastSequence) && lastSequence >= 0 && lastSequence < signal.sequence
      && Number.isSafeInteger(now) && Math.abs(now - signal.issued_at) <= 60
      && equalBytes(identity.credential, utf8(expected.sender_device_id))
      && equalBytes(encodePythonJson(signal.context), encodePythonJson(expected))
      && verifyEd25519(identity.signingPublicKey, signature, voiceSigningBytes(signal));
  } catch {
    return false;
  }
}

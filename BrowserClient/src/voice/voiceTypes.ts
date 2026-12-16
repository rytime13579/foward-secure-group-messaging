import type { GroupPolicy, TrustedIdentity } from "discord2-security-ts";

export interface VoiceGroup {
  id: string;
  name: string;
  epoch: number;
  policy: GroupPolicy;
  signingKeys: ReadonlyMap<string, Uint8Array>;
}

export interface VoiceAccount {
  device_id: string;
  account_id: string;
  username: string;
}

export interface VoiceIdentity extends VoiceAccount, TrustedIdentity {}

export interface VoicePeer extends VoiceAccount {
  generation: string;
  joined_at: string;
  connected: boolean;
}

export interface CallView {
  group_id: string;
  call_id: string;
  slot: number;
  created_at: string;
  creator_device_id?: string | null;
  status: "active";
  participant_count: number;
  participant_limit: number;
  dismissed: boolean;
  participation: VoicePeer | null;
}

export const defaultLimits = {
  reconnect_seconds: 45, actions_per_minute: 120,
  frame_bytes: 49152, candidate_bytes: 2048, sdp_bytes: 32768,
  signals_per_minute: 1200, signal_bytes_per_minute: 4194304, queue_size: 64,
};
export type VoiceLimits = typeof defaultLimits;

export interface ActiveCalls {
  calls: CallView[];
  call_limit: number;
  limits: VoiceLimits;
}

export interface IceConfiguration {
  config: RTCConfiguration;
  renewAt: number;
  expiresAt: number;
}

export function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function uuid(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);
}

export function time(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

export function voicePeer(value: unknown): value is VoicePeer {
  return record(value) && uuid(value.generation) && uuid(value.account_id) && time(value.joined_at)
    && typeof value.connected === "boolean" && typeof value.device_id === "string" && value.device_id.length <= 128
    && typeof value.username === "string" && value.username.length > 0;
}

export function matches(peer: VoiceAccount, identity: VoiceAccount | undefined): boolean {
  return identity !== undefined && peer.account_id === identity.account_id && peer.device_id === identity.device_id
    && peer.username === identity.username;
}

export class VoiceFailure extends Error {}
export class TrustFailure extends VoiceFailure {
  constructor() {
    super("Could not verify the group’s voice identities. Sync chat and check device access.");
  }
}

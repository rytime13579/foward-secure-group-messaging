import { BrowserAuthError, request } from "../chat/browserAuth";
import type { GroupRoster } from "../chat/groupChat";
import { defaultLimits, record, time, uuid, VoiceFailure, voicePeer } from "./voiceTypes";
import type { ActiveCalls, CallView, IceConfiguration, VoiceLimits, VoicePeer } from "./voiceTypes";

const group = (id: string) => "/api/groups/" + encodeURIComponent(id);
const call = (id: string) => "/api/calls/" + encodeURIComponent(id);
const invalid = () => new VoiceFailure("The voice service returned an invalid response.");

function integer(value: unknown, max: number) {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 && value <= max;
}

function limits(value: unknown): value is VoiceLimits {
  return record(value) && integer(value.reconnect_seconds, 300) && integer(value.actions_per_minute, 1200)
    && integer(value.frame_bytes, 65536) && integer(value.sdp_bytes, 49152) && integer(value.candidate_bytes, 2048)
    && integer(value.queue_size, 256) && integer(value.signals_per_minute, 6000)
    && integer(value.signal_bytes_per_minute, 33554432);
}

function isCall(value: unknown, id: string): value is CallView {
  return record(value) && value.group_id === id && uuid(value.call_id) && value.status === "active"
    && time(value.created_at) && integer(value.slot, 8) && integer(value.participant_count, 64)
    && integer(value.participant_limit, 64) && typeof value.dismissed === "boolean"
    && (value.creator_device_id == null || typeof value.creator_device_id === "string")
    && (value.participation === null || voicePeer(value.participation));
}

export function iceConfiguration(data: unknown, relayOnly: boolean): IceConfiguration {
  const policy = relayOnly ? "relay" : "all";
  if (!record(data) || data.ice_transport_policy !== policy || !time(data.renew_at) || !time(data.expires_at)
      || !Array.isArray(data.ice_servers) || data.ice_servers.length > 2) throw invalid();
  const iceServers: RTCIceServer[] = [];
  const renewAt = Date.parse(data.renew_at);
  const expiresAt = Date.parse(data.expires_at);
  if (renewAt <= Date.now() || renewAt >= expiresAt) throw invalid();
  for (const entry of data.ice_servers) {
    if (!record(entry) || !Array.isArray(entry.urls) || !entry.urls.length || entry.urls.length > 3
        || !entry.urls.every((url: unknown) => typeof url === "string")) throw invalid();
    const urls: string[] = entry.urls;
    if (!relayOnly && urls.every((url) => /^stun:[\w.-]+:\d{1,5}$/.test(url))) {
      iceServers.push({ urls });
    } else if (urls.every((url) => /^turns?:[\w.-]+:\d{1,5}\?transport=(udp|tcp)$/.test(url))
        && typeof entry.username === "string" && entry.username && typeof entry.credential === "string" && entry.credential) {
      iceServers.push({ urls, username: entry.username, credential: entry.credential });
    } else throw invalid();
  }
  if (!iceServers.some((server) => server.credential)) throw invalid();
  return { config: { iceServers, iceTransportPolicy: policy }, renewAt, expiresAt };
}

export function retryDelay(error: BrowserAuthError) {
  const value = error.retryAfter;
  const delay = (ms: number) => Math.min(2_147_483_647, Math.max(1000, ms));
  if (value && /^\d+$/.test(value)) return delay(Number(value) * 1000);
  if (value && Number.isFinite(Date.parse(value))) return delay(Date.parse(value) - Date.now());
  return 60_000 - Date.now() % 60_000 + 1000;
}

export function voiceMessage(error: unknown): string {
  if (error instanceof VoiceFailure) return error.message;
  if (error instanceof BrowserAuthError) {
    switch (error.status) {
      case 401: return "Your session has ended.";
      case 403: return "This browser no longer has access to the call.";
      case 404: return "This call is no longer available.";
      case 409: return "The call changed, is full, or your account is already in a call. Check the active calls.";
      case 422: return "The voice service could not accept this request.";
      case 429: return "Call limit reached. Try again in " + Math.ceil(retryDelay(error) / 1000) + " seconds.";
      case 503: return "Voice service unavailable. Check the TURN configuration or try again later.";
    }
  }
  return "Could not reach the voice service. Check your connection and try again.";
}

export class VoiceApi {
  private async fetch<T>(path: string, method: string, signal?: AbortSignal) {
    const timeout = AbortSignal.timeout(8_000);
    return request<T>(path, method, undefined, signal ? AbortSignal.any([signal, timeout]) : timeout);
  }

  roster(id: string, signal: AbortSignal) {
    return this.fetch<GroupRoster>(group(id) + "/roster?voice=true", "GET", signal);
  }

  async active(id: string, signal: AbortSignal): Promise<ActiveCalls> {
    const result = await this.fetch<unknown>(group(id) + "/calls/active", "GET", signal);
    if (!record(result) || typeof result.call_limit !== "number" || !integer(result.call_limit, 8)
        || !Array.isArray(result.calls) || result.calls.length > 8
        || !result.calls.every((v: unknown): v is CallView => isCall(v, id))
        || new Set(result.calls.map((c) => c.slot)).size !== result.calls.length
        || new Set(result.calls.map((c) => c.call_id)).size !== result.calls.length) throw invalid();
    const settings = result.limits ?? defaultLimits;
    if (!limits(settings)) throw invalid();
    return { calls: result.calls, call_limit: result.call_limit, limits: settings };
  }

  // Admissions finish even if the user cancels. The caller releases a late
  // response by its precise generation, never by a newer tab's participation.
  async start(id: string, slot: number) {
    const result = await this.fetch<unknown>(group(id) + "/calls?slot=" + slot, "POST");
    if (!isCall(result, id) || result.slot !== slot || !result.participation) throw invalid();
    return result;
  }

  async join(id: string): Promise<VoicePeer> {
    const peer = await this.fetch<unknown>(call(id) + "/join", "POST");
    if (!voicePeer(peer)) throw invalid();
    return peer;
  }

  async participants(id: string, signal: AbortSignal) {
    const result = await this.fetch<unknown>(call(id) + "/participants", "GET", signal);
    if (!Array.isArray(result) || result.length > 64 || !result.every(voicePeer)) throw invalid();
    return result;
  }

  leave(id: string, generation: string) {
    // A real page close may outlive the document. Navigating inside the
    // workspace never takes this path.
    return request<void>(call(id) + "/leave?generation=" + encodeURIComponent(generation),
      "POST", undefined, AbortSignal.timeout(8000), true);
  }

  decline(id: string) {
    return this.fetch<void>(call(id) + "/decline", "POST");
  }

  async credentials(id: string, relayOnly: boolean, signal: AbortSignal) {
    return iceConfiguration(await this.fetch<unknown>(
      call(id) + "/turn-credentials?relay_only=" + relayOnly, "POST", signal), relayOnly);
  }
}

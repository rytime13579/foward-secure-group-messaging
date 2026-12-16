import type { VoiceSignal } from "discord2-security-ts";
import type { VoiceLimits } from "./voiceTypes";

export interface Description {
  fragment: string;
  mid: string | null;
}

const fragmentPattern = /^[A-Za-z0-9+/]{4,256}$/;

function address(host: string) {
  if (host.length > 253) return false;
  if (/^[0-9a-z-]{1,63}(?:\.[0-9a-z-]{1,63})*\.local\.?$/i.test(host)) return true;
  if (host.includes(":")) {
    return /^[\da-f:.]+$/i.test(host) && URL.canParse("http://[" + host + "]/");
  }
  const parts = host.split(".");
  return parts.length === 4 && parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

function positive(text: string, maximum: number) {
  return /^\d+$/.test(text) && Number(text) > 0 && Number(text) <= maximum;
}

// Mirror the server's bounded audio profile before handing any data to the ICE
// agent. Inspect the exact strings without rewriting signed descriptions.
export function iceLine(line: string, limits: VoiceLimits, fragment: string | null, relayOnly = false) {
  if (line.length > limits.candidate_bytes || !/^[ -~]+$/.test(line)) return false;
  const parts = line.split(" ");
  if (parts.length < 8 || parts.length % 2 || parts.includes("")) return false;
  const [foundation, component, protocol, priority, host, port, marker, type] = parts;
  if (!/^candidate:[A-Za-z0-9+/]{1,32}$/.test(foundation!) || !/^[12]$/.test(component!)
      || !/^(tcp|udp)$/i.test(protocol!) || !positive(priority!, 0xffffffff) || !address(host!)
      || !positive(port!, 65535) || marker !== "typ" || !/^(host|relay|prflx|srflx)$/.test(type!)
      || (relayOnly && type !== "relay")) return false;
  const extensions = new Map<string, string>();
  for (let i = 8; i < parts.length; i += 2) {
    const key = parts[i]!;
    const value = parts[i + 1]!;
    if (extensions.has(key) || !/^[A-Za-z0-9_-]{1,64}$/.test(key)) return false;
    if (key === "raddr" && (!address(value) || (relayOnly && value !== "0.0.0.0" && value !== "::"))) return false;
    if (key === "rport" && (!/^\d+$/.test(value) || Number(value) > 65535)) return false;
    if (key === "ufrag" && (!fragmentPattern.test(value) || (fragment !== null && fragment !== value))) return false;
    extensions.set(key, value);
  }
  return protocol!.toLowerCase() === "tcp" ? /^(active|passive|so)$/.test(extensions.get("tcptype") ?? "")
    : !extensions.has("tcptype");
}

export function candidate(data: VoiceSignal["payload"], limits: VoiceLimits, description?: Description,
  relayOnly = false): RTCIceCandidateInit | undefined {
  const { candidate, sdpMid, sdpMLineIndex, usernameFragment } = data;
  if (Object.keys(data).length !== 4 || typeof candidate !== "string" || sdpMLineIndex !== 0
      || !(sdpMid === null || (typeof sdpMid === "string" && /^[!-~]{1,64}$/.test(sdpMid)))
      || !(usernameFragment === null || (typeof usernameFragment === "string" && fragmentPattern.test(usernameFragment)))
      || (description && ((usernameFragment !== null && description.fragment !== usernameFragment)
        || (sdpMid !== null && description.mid !== sdpMid)))
      || !iceLine(candidate, limits, description?.fragment ?? usernameFragment, relayOnly)) return;
  return { candidate, sdpMid, sdpMLineIndex, usernameFragment };
}

export function audioDescription(sdp: string, offer: boolean, limits: VoiceLimits, relayOnly = false): Description | undefined {
  if (sdp.length > limits.sdp_bytes) return;
  const lines = sdp.replaceAll("\r\n", "\n").replace(/\n$/, "").split("\n");
  if (lines.length > 512 || lines[0] !== "v=0" || !/^o=\S+ \d+ \d+ IN IP[46] \S+$/.test(lines[1] ?? "")
      || !lines[2]?.startsWith("s=")) return;
  let media = false;
  let timing = false;
  let fingerprint = false;
  let fragment = "";
  let mid: string | null = null;
  const attributes = new Set<string>();
  const embedded: string[] = [];
  for (const [index, line] of lines.entries()) {
    if (!/^[a-z]=[ -~]{1,4096}$/.test(line) || /^(k=|a=crypto:|a=key-mgmt:)/i.test(line)
        || (index >= 3 && /^[vos]=/.test(line))) return;
    if (line.startsWith("t=")) {
      if (timing || media || !/^t=\d+ \d+$/.test(line)) return;
      timing = true;
    } else if (line.startsWith("m=")) {
      const match = /^m=audio (\d{1,5}) (?:UDP|TCP)\/TLS\/RTP\/SAVPF((?: \d{1,3})+)$/.exec(line);
      if (media || !timing || !match || !positive(match[1]!, 65535)
          || match[2]!.trim().split(" ").some((codec) => Number(codec) > 127)) return;
      media = true;
    } else if (line.startsWith("a=fingerprint:")) {
      const match = /^a=fingerprint:sha-(256|384|512) ([\da-fA-F]{2}(?::[\da-fA-F]{2})+)$/.exec(line);
      if (!match || match[2]!.split(":").length * 8 !== Number(match[1])) return;
      fingerprint = true;
    } else if (line.startsWith("a=mid:")) {
      if (!media || mid !== null || !/^[!-~]{1,64}$/.test(line.slice(6))) return;
      mid = line.slice(6);
    } else if (line.startsWith("a=candidate:")) {
      if (!media || embedded.length >= 64) return;
      embedded.push(line.slice(2));
    } else if (/^a=(ice-ufrag|ice-pwd|setup)$/.test(line)) {
      return;
    } else if (/^a=(ice-ufrag|ice-pwd|setup):/.test(line)) {
      const name = line.slice(2, line.indexOf(":"));
      const value = line.slice(line.indexOf(":") + 1);
      const key = (media ? "m" : "s") + name;
      if (attributes.has(key)) return;
      attributes.add(key);
      if (name === "ice-ufrag") {
        if (!fragmentPattern.test(value)) return;
        fragment = value;
      }
      if (name === "ice-pwd" && !/^[A-Za-z0-9+/]{22,256}$/.test(value)) return;
      if (name === "setup" && !(offer ? value === "actpass" : /^(active|passive)$/.test(value))) return;
    }
  }
  if (!media || !fingerprint || !fragment || !["ice-pwd", "setup"].every((name) =>
    attributes.has("m" + name) || attributes.has("s" + name))
      || !embedded.every((line) => iceLine(line, limits, fragment, relayOnly))) return;
  return { fragment, mid };
}

export function validPayload(kind: VoiceSignal["type"], data: VoiceSignal["payload"], limits: VoiceLimits, relayOnly = false) {
  if (kind === "voice.signal.offer" || kind === "voice.signal.answer") {
    return Object.keys(data).length === 1 && typeof data.sdp === "string"
      && Boolean(audioDescription(data.sdp, kind === "voice.signal.offer", limits, relayOnly));
  }
  if (kind === "voice.signal.ice_candidate") return Boolean(candidate(data, limits, undefined, relayOnly));
  return (kind === "voice.signal.ice_complete" || kind === "voice.signal.restart") && !Object.keys(data).length;
}

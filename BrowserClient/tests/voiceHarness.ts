import { ClientSecurity, voiceConnectionId } from "discord2-security-ts";
import type { VoiceSignal } from "discord2-security-ts";
import { base64 } from "../src/chat/membershipCodec";
import { VoiceSignaling, SignalBudget, voiceEvent } from "../src/voice/voiceSignaling";
import type { SignedSignal } from "../src/voice/voiceSignaling";
import { VoicePeerConnection } from "../src/voice/voicePeerConnection";
import { VoiceAudio } from "../src/voice/voiceAudio";
import { defaultLimits } from "../src/voice/voiceTypes";
import { verifiedParticipants, verifyRoster } from "../src/voice/voiceTrust";
import { iceConfiguration } from "../src/voice/voiceApi";
import { VoiceQueue } from "../src/voice/voiceQueue";
import { audioDescription, iceLine, candidate } from "../src/voice/voiceProfile";

const group = "Studio";
const callId = crypto.randomUUID();
const negotiation = crypto.randomUUID();
const sdp = "v=0\r\no=- 123 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
  + "c=IN IP4 0.0.0.0\r\na=mid:0\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwxyz\r\n"
  + "a=fingerprint:sha-256 " + Array(32).fill("AB").join(":") + "\r\na=setup:actpass\r\na=rtpmap:111 opus/48000/2\r\n";
const host = "candidate:1 1 udp 2130706431 192.0.2.1 3478 typ host generation 0 ufrag abcd";
const ice = { candidate: host, sdpMid: "0", sdpMLineIndex: 0, usernameFragment: "abcd" };

function member(username: string) {
  const device_id = "browser-" + username;
  const security = new ClientSecurity(device_id, username, crypto.getRandomValues(new Uint8Array(32)));
  const peer = { account_id: crypto.randomUUID(), device_id, generation: crypto.randomUUID(), username,
    joined_at: new Date().toISOString(), connected: true };
  const identity = { ...peer, credential: new TextEncoder().encode(device_id), signingPublicKey: security.signingPublicKey };
  return { security, peer, identity };
}
const alice = member("alice");
const bob = member("bob");
const carol = member("carol");

function signed(changes: Partial<VoiceSignal> = {}): SignedSignal {
  const a = alice.peer;
  const b = bob.peer;
  const signal: VoiceSignal = { version: 1, type: "voice.signal.offer", issued_at: Math.floor(Date.now() / 1000),
    context: { call_id: callId, group_id: group, sender_device_id: a.device_id, sender_account_id: a.account_id,
      sender_generation: a.generation, recipient_device_id: b.device_id, recipient_account_id: b.account_id,
      recipient_generation: b.generation, connection_id: voiceConnectionId(a.generation, b.generation) },
    payload: { sdp }, sequence: 1, negotiation_id: negotiation, ...changes };
  return { signal, signature: base64(alice.security.signVoiceSignal(signal)) };
}

function fails(action: () => unknown) {
  try { action(); return false; } catch { return true; }
}

export function signatures() {
  const frames: string[] = [];
  const stream = new VoiceSignaling(group, callId, bob.peer, (s) => bob.security.signVoiceSignal(s),
    (body) => Boolean(frames.push(body)), new SignalBudget(), defaultLimits, false);
  const packet = signed();
  const ctx = packet.signal.context;
  const other = crypto.randomUUID();
  const verify = (body: SignedSignal, last = 0) => stream.verify(body, alice.peer, alice.identity, last);
  const context = { ...ctx, sender_generation: other, connection_id: voiceConnectionId(other, bob.peer.generation) };
  for (const target of [alice, carol, alice]) stream.send(target.peer, "voice.signal.ice_complete", negotiation, {});
  const valid = JSON.stringify(packet);
  return {
    accepted: verify(packet),
    sequences: frames.map((body) => {
      const parsed = voiceEvent(body);
      return parsed && "signal" in parsed ? parsed.signal.sequence : null;
    }),
    duplicate: Boolean(voiceEvent(valid.replace('"version":1', '"version":1,"version":1'))),
    extra: Boolean(voiceEvent(JSON.stringify({ ...packet, hint: "ignore me" }))),
    invalid: [
      verify({ ...packet, signature: base64(new Uint8Array(64)) }),
      verify({ ...packet, signal: { ...packet.signal, payload: { sdp: sdp.replace("AB", "AC") } } }),
      verify(packet, 1), verify(packet, 2), verify(signed({ issued_at: 1 })),
      verify(signed({ issued_at: Math.floor(Date.now() / 1000) + 62 })),
      verify(signed({ context: { ...ctx, call_id: other } })),
      verify(signed({ context: { ...ctx, group_id: "other" } })),
      verify(signed({ context: { ...ctx, recipient_account_id: other } })),
      verify(signed({ context: { ...ctx, recipient_device_id: carol.peer.device_id } })),
      verify(signed({ context })), verify(signed({ context: { ...ctx, recipient_generation: other,
        connection_id: voiceConnectionId(alice.peer.generation, other) } })),
      stream.verify(packet, alice.peer, { ...alice.identity, signingPublicKey: carol.identity.signingPublicKey }, 0),
      verify(signed({ payload: { sdp: sdp.replace("audio", "video") } })),
      verify(signed({ type: "voice.signal.ice_candidate", payload: { ...ice, candidate: "candidate:invalid" } })),
    ].filter(Boolean).length,
  };
}

export function profile() {
  const valid = (value: string, relay = false) => Boolean(audioDescription(value, true, defaultLimits, relay));
  const malformed = [
    sdp.replace("m=audio", "m=video"), sdp.replace("UDP/TLS/RTP/SAVPF", "RTP/AVP"),
    sdp.replace("actpass", "active"), sdp.replace("fingerprint", "ignore"),
    sdp.replace("sha-256", "sha-1"), sdp.replace("AB:AB:", ""),
    sdp.replace("ice-ufrag:abcd", "ice-ufrag:a"), sdp.replace("ice-pwd:", "bad:"),
    sdp + "k=secret\r\n", sdp + "a=crypto:bad\r\n", sdp + "a=key-mgmt:bad\r\n",
    sdp + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
    sdp + "a=candidate:bad\r\n", sdp + "a=ice-ufrag:abcd\r\n", sdp + "a=ice-pwd\r\n",
    sdp + "a=bad:\x00\r\n", sdp + "a=" + "x".repeat(4097), sdp + "a=x\r\n".repeat(512),
  ];
  const relay = host.replace("typ host", "typ relay");
  const invalid = [host.replace("192.0.2.1", "example.com"), host.replace("udp", "tcp"), host + " bad",
    host.replace("host", "unknown"), host.replace("3478", "65536"), host + " ufrag abcd",
    host + " raddr 600.0.1.1", host + " tcptype active", host.replace("abcd", "other")];
  return {
    offer: valid(sdp), answer: Boolean(audioDescription(sdp.replace("actpass", "active"), false, defaultLimits)),
    host: valid(sdp + "a=" + host + "\r\n"), relay: valid(sdp + "a=" + relay + "\r\n", true),
    malformed: malformed.filter((value) => valid(value)).length,
    ice: invalid.filter((line) => iceLine(line, defaultLimits, "abcd")).length,
    direct: valid(sdp + "a=" + host + "\r\n", true) || iceLine(host, defaultLimits, "abcd", true),
    mismatch: Boolean(candidate(ice, defaultLimits, { mid: "0", fragment: "wrong" })),
    badMid: Boolean(candidate(ice, defaultLimits, { mid: "1", fragment: "abcd" })),
  };
}

export function trust() {
  const accounts = [alice, bob].map(({ peer }) => ({ account_id: peer.account_id, username: peer.username, online: true }));
  const members = [alice, bob].map(({ peer, identity }) => ({ ...peer, online: true,
    signing_public_key_b64: base64(identity.signingPublicKey) }));
  const groupView = { id: group, name: group, policy: "equal-member" as const, epoch: 2,
    signingKeys: new Map([alice, bob].map(({ peer, identity }) => [peer.device_id, identity.signingPublicKey])) };
  const roster = { accounts, members, epoch: 2 };
  const trusted = verifyRoster(groupView, alice.peer, roster);
  const newAccount = crypto.randomUUID();
  return {
    verified: verifiedParticipants([alice.peer, bob.peer, carol.peer], trusted).length,
    removed: verifyRoster(groupView, alice.peer, { ...roster, members: [members[0]!], epoch: 3 }, trusted).size,
    changed: fails(() => verifyRoster(groupView, alice.peer, { ...roster,
      members: [members[0]!, { ...members[1]!, signing_public_key_b64: base64(carol.identity.signingPublicKey) }] })),
    swapped: fails(() => verifyRoster(groupView, alice.peer, { ...roster,
      accounts: [accounts[0]!, { ...accounts[1]!, account_id: newAccount }],
      members: [members[0]!, { ...members[1]!, account_id: newAccount }] }, trusted)),
    impostor: fails(() => verifiedParticipants([{ ...bob.peer, account_id: alice.peer.account_id }], trusted)),
    duplicate: fails(() => verifiedParticipants([alice.peer, alice.peer], trusted)),
    missingSelf: fails(() => verifyRoster(groupView, carol.peer, roster)),
    revoked: fails(() => verifyRoster(groupView, alice.peer, { ...roster, accounts: [] })),
  };
}

export async function bounds() {
  const queue = new VoiceQueue<number>(64, 128 * 1024);
  for (let n = 0; n < 64; n++) if (!queue.push(n, 2048)) throw new Error("Early queue rejection");
  const count = !queue.push(65, 0);
  const fifo = queue.shift() === 0 && queue.shift() === 1;
  const size = !queue.push(66, 4097);
  queue.clear();
  const cleared = queue.shift() === undefined;
  const stale = new VoiceQueue<number>(1, 10, 2);
  stale.push(1, 10);
  await new Promise((resolve) => setTimeout(resolve, 10));
  const budget = new SignalBudget();
  const limits = { ...defaultLimits, signals_per_minute: 2, signal_bytes_per_minute: 5000, frame_bytes: 3000 };
  const quota = !budget.charge(3001, limits) && budget.charge(3000, limits) && !budget.charge(2001, limits)
    && budget.charge(1999, limits) && !budget.charge(1, limits);
  const relay = { ice_transport_policy: "relay", renew_at: new Date(Date.now() + 5000).toISOString(),
    expires_at: new Date(Date.now() + 10000).toISOString(), ice_servers: [
      { urls: ["turn:localhost:3478?transport=udp"], username: "test", credential: "test" },
    ] };
  return { count, fifo, size, cleared, expired: stale.shift() === undefined, quota,
    relay: iceConfiguration(relay, true).config.iceTransportPolicy,
    noFallback: fails(() => iceConfiguration({ ...relay, ice_transport_policy: "all" }, true)),
    noStun: fails(() => iceConfiguration({ ...relay, ice_servers: [{ urls: ["stun:localhost:3478"] }, ...relay.ice_servers] }, true)),
  };
}

// Exercise the actual production verification boundary on a real native peer.
// Even malformed but correctly signed media must not reach the browser APIs.
export async function peerBoundary() {
  const sent: string[] = [];
  const stream = new VoiceSignaling(group, callId, bob.peer, (s) => bob.security.signVoiceSignal(s),
    (body) => Boolean(sent.push(body)), new SignalBudget(), defaultLimits, false);
  const context = new AudioContext();
  const microphone = context.createMediaStreamDestination().stream;
  const capture = navigator.mediaDevices.getUserMedia;
  navigator.mediaDevices.getUserMedia = async () => microphone;
  const audio = new VoiceAudio(bob.peer.device_id, { changed() {}, stopped() {} });
  const sender = new RTCPeerConnection();
  await audio.capture(new AbortController().signal);
  const pending = new VoicePeerConnection(alice.peer, alice.identity, bob.peer.device_id, stream, {}, audio, () => {});
  const proto = RTCPeerConnection.prototype;
  const description = proto.setRemoteDescription;
  const add = proto.addIceCandidate;
  let descriptions = 0;
  let candidates = 0;
  proto.setRemoteDescription = new Proxy(description, {
    apply(target, self, args) { descriptions++; return Reflect.apply(target, self, args); },
  });
  proto.addIceCandidate = new Proxy(add, {
    apply(target, self, args) { candidates++; return Reflect.apply(target, self, args); },
  });
  try {
    const mark = { last: 0 };
    const receive = (frame: SignedSignal) => pending.receive(frame, JSON.stringify(frame).length, mark);
    sender.addTransceiver("audio");
    const offer = await sender.createOffer();
    if (!offer.sdp) throw new Error("No audio SDP");
    const good = signed({ payload: { sdp: offer.sdp } });
    receive({ ...good, signature: base64(new Uint8Array(64)) });
    receive(signed({ context: { ...good.signal.context, recipient_account_id: crypto.randomUUID() } }));
    receive(signed({ payload: { sdp: offer.sdp.replace("m=audio", "m=video") } }));
    const invalidAccepted = mark.last;
    receive(good);
    for (let n = 0; n < 100 && !sent.length; n++) await new Promise((resolve) => setTimeout(resolve, 10));
    receive(good);
    const invalidIce = signed({ type: "voice.signal.ice_candidate", sequence: 2, payload: ice });
    receive({ ...invalidIce, signature: base64(new Uint8Array(64)) });
    receive(invalidIce); // Correct signature, wrong ICE ufrag
    receive(signed({ type: "voice.signal.ice_complete", sequence: 3, negotiation_id: crypto.randomUUID(), payload: {} }));
    const end = signed({ type: "voice.signal.ice_complete", sequence: 4, payload: {} });
    receive(end);
    receive(end);
    await new Promise((resolve) => setTimeout(resolve, 100));
    return { invalidAccepted, descriptions, candidates, answered: sent.length > 0, last: mark.last };
  } finally {
    pending.close();
    sender.close();
    audio.close();
    await context.close();
    proto.setRemoteDescription = description;
    proto.addIceCandidate = add;
    navigator.mediaDevices.getUserMedia = capture;
  }
}

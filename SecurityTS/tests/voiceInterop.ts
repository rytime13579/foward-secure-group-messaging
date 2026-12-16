import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { ClientSecurity, verifyVoiceSignal, voiceConnectionId, voiceSigningBytes } from "discord2-security-ts";
import type { VoiceSignal } from "discord2-security-ts";
import { bytesToHex, fromPythonHex } from "../src/internal/bytes.ts";

test("both languages sign and verify identical WebRTC signaling bytes", () => {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const alice = new ClientSecurity("alice", "Alice", seed);
  const identity = { credential: new TextEncoder().encode("alice"), signingPublicKey: alice.signingPublicKey };
  const first = crypto.randomUUID(), second = crypto.randomUUID();
  const context = {
    sender_generation: first, recipient_generation: second, connection_id: voiceConnectionId(first, second),
    sender_device_id: "alice", recipient_device_id: "bob", call_id: crypto.randomUUID(), group_id: "群-🎧",
    sender_account_id: crypto.randomUUID(), recipient_account_id: crypto.randomUUID(),
  };
  const descriptions: Pick<VoiceSignal, "type" | "payload">[] = [
    { type: "voice.signal.offer", payload: { sdp: "v=0\r\na=fingerprint:sha-256 AA:BB\r\n" } },
    { type: "voice.signal.answer", payload: { sdp: "v=0\r\na=fingerprint:sha-256 AB:CD\r\n" } },
    { type: "voice.signal.ice_candidate", payload: {
      sdpMid: "0", usernameFragment: null, candidate: "candidate:1 1 UDP 20 192.0.2.1 9999 typ host", sdpMLineIndex: 0,
    } },
    { type: "voice.signal.ice_complete", payload: {} },
    { type: "voice.signal.restart", payload: {} },
  ];
  for (const [index, description] of descriptions.entries()) {
    const signal: VoiceSignal = {
      ...description, context, version: 1, sequence: index + 1, issued_at: 12345, negotiation_id: crypto.randomUUID(),
    };
    const signature = bytesToHex(alice.signVoiceSignal(signal));
    const result = JSON.parse(execFileSync(process.env.SECURITY_INTEROP_PYTHON ?? "python",
      ["-m", "SecurityTS.tests.voice_interop"], {
        cwd: fileURLToPath(new URL("../../", import.meta.url)), encoding: "utf-8", timeout: 10000,
        input: JSON.stringify({ seed: bytesToHex(seed), signal, signature }),
      })) as Record<string, unknown>;
    assert.equal(result.bytes, bytesToHex(voiceSigningBytes(signal)));
    assert.equal(result.signature, signature);
    assert.ok(verifyVoiceSignal(signal, fromPythonHex(result.signature), identity, context, index, 12345));
  }
});

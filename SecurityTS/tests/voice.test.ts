import assert from "node:assert/strict";
import { test } from "node:test";
import { ClientSecurity, verifyVoiceSignal, voiceConnectionId, voiceSigningBytes } from "discord2-security-ts";
import type { VoiceSignal } from "discord2-security-ts";

test("device signatures bind the peer, DTLS fingerprint, sequence, time and negotiation", () => {
  const security = new ClientSecurity("alice", "Alice", crypto.getRandomValues(new Uint8Array(32)));
  const trusted = { credential: new TextEncoder().encode("alice"), signingPublicKey: security.signingPublicKey };
  const first = crypto.randomUUID(), second = crypto.randomUUID();
  const context = {
    sender_device_id: "alice", recipient_device_id: "bob", call_id: crypto.randomUUID(), group_id: "group",
    sender_account_id: crypto.randomUUID(), recipient_account_id: crypto.randomUUID(),
    sender_generation: first, recipient_generation: second, connection_id: voiceConnectionId(first, second),
  };
  assert.equal(context.connection_id, voiceConnectionId(second, first));
  const signal: VoiceSignal = {
    version: 1, type: "voice.signal.answer", context, negotiation_id: crypto.randomUUID(),
    sequence: 4, issued_at: 1000, payload: { sdp: "a=fingerprint:sha-256 AB:CD\r\n" },
  };
  const signature = security.signVoiceSignal(signal);
  const valid = (s = signal, seq = 3, time = 1000) => verifyVoiceSignal(s, signature, trusted, context, seq, time);
  assert.ok(valid());
  assert.ok(!valid(signal, 4) && !valid(signal, 5) && !valid(signal, 1, 1061));
  assert.ok(!valid({ ...signal, payload: { sdp: "a=fingerprint:sha-256 AB:CE\r\n" } }));
  assert.ok(!valid({ ...signal, negotiation_id: crypto.randomUUID() }));
  assert.ok(!valid({ ...signal, type: "voice.signal.offer" }));
  for (const field of Object.keys(context)) {
    const changed = { ...context, [field]: crypto.randomUUID() };
    assert.ok(!valid({ ...signal, context: changed }));
    assert.ok(!verifyVoiceSignal(signal, signature, trusted, changed, 0, 1000));
  }
  assert.ok(!verifyVoiceSignal(signal, signature, { ...trusted, signingPublicKey: new Uint8Array(32) }, context, 0, 1000));
  assert.ok(!verifyVoiceSignal(signal, signature.slice(1), trusted, context, 0, 1000));
  assert.throws(() => security.signVoiceSignal({ ...signal, context: { ...context, sender_device_id: "bob" } }));
  assert.throws(() => voiceSigningBytes({ ...signal, payload: { ...signal.payload, unexpected: "data" } }));
  assert.throws(() => voiceSigningBytes({ ...signal, sequence: 2 ** 53 }));
});

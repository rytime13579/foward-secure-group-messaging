import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_ATTACHMENT_CHUNK_BYTES, AttachmentError, decryptAttachmentBlob, decryptAttachmentChunk,
  encryptAttachmentBlob, parseAttachmentDescriptor,
} from "discord2-security-ts";
import { bytesToHex, fromPythonHex } from "../src/internal/bytes.ts";

const expected = { group_id: "Cross-language/群", attachment_id: "740fb11c-89ef-41da-b126-f758e621be4b" };
const plaintext = "000180fffefd00";

function askPython(payload: Readonly<Record<string, unknown>>): Record<string, unknown> {
  return JSON.parse(execFileSync(process.env.SECURITY_INTEROP_PYTHON ?? "python", ["-m", "SecurityTS.tests.attachment_interop"], {
    cwd: fileURLToPath(new URL("../../", import.meta.url)), input: JSON.stringify({ ...expected, ...payload }), encoding: "utf-8",
    timeout: 10_000,
  })) as Record<string, unknown>;
}

test("Python attachment ciphertext decrypts through the TypeScript public Blob API", async () => {
  const result = askPython({ operation: "encrypt", plaintext });
  const descriptor = parseAttachmentDescriptor(result.descriptor);
  const wire = fromPythonHex(result.ciphertext);
  await decryptAttachmentBlob(new Blob([new Uint8Array(wire)]), descriptor, expected, (chunk) => {
    assert.equal(bytesToHex(chunk), plaintext);
  });
  await assert.rejects(decryptAttachmentChunk(descriptor, expected, 0, wire.subarray(0, wire.length - 1)), AttachmentError);
  const tampered = new Uint8Array(wire);
  tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 1;
  await assert.rejects(decryptAttachmentChunk(descriptor, expected, 0, tampered), AttachmentError);
  assert.throws(() => parseAttachmentDescriptor({ ...descriptor, format_version: 2 }), AttachmentError);
});

test("TypeScript attachment ciphertext decrypts in Python and tampering is rejected", async () => {
  const blob = new Blob([new Uint8Array(fromPythonHex(plaintext))]);
  let wire: Uint8Array = new Uint8Array();
  const sender = await encryptAttachmentBlob(blob, {
    ...expected, filename: "profile.png", mime_type: "image/png", attachment_type: "image",
    plaintext_bytes: blob.size, chunk_bytes: DEFAULT_ATTACHMENT_CHUNK_BYTES,
  }, (part) => { wire = part; });
  const descriptor = sender.descriptor(crypto.randomUUID());
  const payload = { operation: "decrypt", descriptor, ciphertext: bytesToHex(wire) };
  assert.deepEqual(askPython(payload), { plaintext });
  assert.deepEqual(askPython({ ...payload, descriptor: { ...descriptor, plaintext_bytes: false } }), { rejected: true });
  assert.deepEqual(askPython({ ...payload, group_id: "different" }), { rejected: true });
  wire[wire.length - 1] = wire[wire.length - 1]! ^ 1;
  assert.deepEqual(askPython({ ...payload, ciphertext: bytesToHex(wire) }), { rejected: true });
});

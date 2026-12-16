import assert from "node:assert/strict";
import { test } from "node:test";

test("loads the package entry point", async () => {
  const api = await import("discord2-security-ts");
  assert.deepEqual(Object.keys(api).sort(), [
    "ATTACHMENT_FORMAT_VERSION", "AttachmentEncryptor", "AttachmentError", "AttachmentLayout", "ClientSecurity",
    "DEFAULT_ATTACHMENT_CHUNK_BYTES", "EPOCH_MESSAGE_LIMIT", "MAX_ATTACHMENT_PLAINTEXT", "ManagedGroupState",
    "MissingSenderGeneration", "PrivateKeyPackage", "Proposal", "PublicKeyPackage", "RatchetTree", "SenderRatchet",
    "ServerSecurity", "TreeNode", "decodeCommit", "decodeEpochZero", "decodeWelcome", "decryptAttachmentBlob",
    "decryptAttachmentChunk", "decryptAttachmentParts", "encodeCommit", "encodeEpochZero", "encodeWelcome",
    "encryptAttachmentBlob", "encryptAttachmentChunks", "parseAttachmentDescriptor",
    "verifyVoiceSignal", "voiceConnectionId", "voiceSigningBytes",
  ]);
});

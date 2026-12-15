import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  AttachmentEncryptor, AttachmentError, AttachmentLayout, decryptAttachmentBlob, decryptAttachmentChunk,
  decryptAttachmentParts, encryptAttachmentBlob, encryptAttachmentChunks, parseAttachmentDescriptor,
} from "discord2-security-ts";
import type { AttachmentDescriptor, AttachmentMetadata } from "discord2-security-ts";
import { bytesToHex, equalBytes, fromPythonHex } from "../src/internal/bytes.ts";
import { sha256 } from "../src/internal/crypto.ts";

const CHUNK = 5 * 1024 ** 2;
const DATA = Uint8Array.of(0, 255, 128, 2, 0, 42);
const STORE = "a6c32ba9-e497-4fd2-9f9c-93ec91748d60";
const IDENTITY = { group_id: "a/group/群", attachment_id: "740fb11c-89ef-41da-b126-f758e621be4b" };

function metadata(size: number): AttachmentMetadata {
  return {
    ...IDENTITY, filename: "sample.mp4", mime_type: "video/mp4", attachment_type: "video",
    plaintext_bytes: size, chunk_bytes: CHUNK,
  };
}

async function seal(data: Uint8Array): Promise<readonly [Uint8Array, AttachmentDescriptor]> {
  const sender = new AttachmentEncryptor(metadata(data.length));
  const part = await sender.encryptChunk(data);
  return [part, sender.descriptor(STORE)];
}

class SlicedBlob extends Blob {
  largestSlice = 0;
  override async arrayBuffer(): Promise<ArrayBuffer> {
    throw new Error("The outer Blob must not be read directly");
  }

  override slice(start = 0, end = this.size): Blob {
    const size = end - start;
    assert(size >= 0 && size <= CHUNK + 52, "Expected a bounded Blob slice");
    this.largestSlice = Math.max(this.largestSlice, size);
    return super.slice(start, end);
  }
}

test("independent keys and attachment sizing including the 5 GB boundary", async () => {
  const [wire, first] = await seal(DATA);
  const [wireAgain, second] = await seal(DATA);
  assert.notEqual(first.key, second.key);
  assert.notEqual(first.nonce_prefix, second.nonce_prefix);
  assert(!equalBytes(wire, wireAgain));
  assert.equal(first.key.length, 64);
  const layout = new AttachmentLayout(5_000_000_000);
  assert.equal(layout.chunkCount, 597);
  assert.equal(layout.ciphertextBytes, 5_000_011_972);
  assert.equal(layout.partRange(596)[1], layout.ciphertextBytes);
  for (const size of [0, -1, 5_000_000_001, 1.5]) assert.throws(() => new AttachmentLayout(size), AttachmentError);
  assert.throws(() => new AttachmentLayout(1, CHUNK - 1), AttachmentError);
  assert.throws(() => layout.partRange(2 ** 32), AttachmentError);
});

test("bounded Blob slices, exact boundaries, and binary range decryption", async () => {
  for (const size of [DATA.length, CHUNK, CHUNK + DATA.length, 2 * CHUNK]) {
    const bytes = new Uint8Array(size).fill(0xa5);
    bytes.set(DATA, size - DATA.length);
    const input = new SlicedBlob([bytes]);
    const parts: Uint8Array<ArrayBuffer>[] = [];
    const sender = await encryptAttachmentBlob(input, metadata(size), (part, number) => {
      assert.equal(number, parts.length + 1);
      parts.push(new Uint8Array(part));
    });
    const desc = parseAttachmentDescriptor(sender.descriptor(STORE));
    const layout = new AttachmentLayout(size, CHUNK);
    assert.equal(parts.length, layout.chunkCount);
    const encrypted = new SlicedBlob(parts);
    assert.equal(encrypted.size, layout.ciphertextBytes);
    let offset = 0;
    await decryptAttachmentBlob(encrypted, desc, IDENTITY, (chunk) => {
      assert(equalBytes(chunk, bytes.subarray(offset, offset + chunk.length)));
      offset += chunk.length;
    });
    assert.equal(offset, size);
    assert.equal(input.largestSlice, Math.min(size, CHUNK));
    assert.equal(encrypted.largestSlice, Math.min(size, CHUNK) + 52);
    const index = parts.length - 1;
    assert(equalBytes(await decryptAttachmentChunk(desc, IDENTITY, index, parts[index]!), bytes.subarray(index * CHUNK)));
    await assert.rejects(sender.encryptChunk(new Uint8Array()), AttachmentError);
  }
});

test("a sender cannot reuse a nonce and retries replay the staged part", async () => {
  const sender = new AttachmentEncryptor(metadata(DATA.length));
  assert.throws(() => sender.finish(), AttachmentError);
  await assert.rejects(sender.encryptChunk(new Uint8Array()), AttachmentError);
  const inProgress = sender.encryptChunk(DATA);
  await assert.rejects(sender.encryptChunk(DATA), AttachmentError);
  const staged = await inProgress;
  assert.equal(sender.finish(), bytesToHex(sha256(staged)));
  assert.equal(sender.finish(), sender.finish());
  await assert.rejects(sender.encryptChunk(Uint8Array.from(DATA, (value) => value ^ 1)), AttachmentError);
  const replacement = new AttachmentEncryptor(metadata(DATA.length));
  await replacement.encryptChunk(DATA);
  assert.notEqual(replacement.descriptor(STORE).key, sender.descriptor(STORE).key);
});

test("rejects incorrect identity, AAD, frame, nonce, key, ciphertext, and tag", async () => {
  const [wire, desc] = await seal(DATA);
  await assert.rejects(decryptAttachmentChunk(desc, { ...IDENTITY, group_id: "other" }, 0, wire), AttachmentError);
  await assert.rejects(decryptAttachmentChunk(desc, { ...IDENTITY, attachment_id: STORE }, 0, wire), AttachmentError);
  for (const candidate of [
    { ...desc, nonce_prefix: "ff".repeat(8) },
    { ...desc, key: "00".repeat(32) },
    { ...desc, group_id: "other" },
    { ...desc, attachment_id: STORE },
    { ...desc, plaintext_bytes: desc.plaintext_bytes + 1, ciphertext_bytes: desc.ciphertext_bytes + 1 },
  ]) {
    await assert.rejects(decryptAttachmentParts([wire], candidate, candidate, () => assert.fail("Unauthenticated chunk")),
      AttachmentError);
  }
  for (const at of [0, 32, 36, wire.length - 1]) {
    const changed = new Uint8Array(wire);
    changed[at] = changed[at]! ^ 1;
    await assert.rejects(decryptAttachmentChunk(desc, IDENTITY, 0, changed), AttachmentError);
  }
});

test("whole-file completeness, ordering, and digest checks", async () => {
  const sender = new AttachmentEncryptor(metadata(3 * CHUNK + DATA.length));
  const block = new Uint8Array(CHUNK);
  const first = await sender.encryptChunk(block);
  const second = await sender.encryptChunk(block.fill(1));
  const third = await sender.encryptChunk(block.fill(2));
  const last = await sender.encryptChunk(DATA);
  const desc = sender.descriptor(STORE);
  for (const parts of [
    [first, second, third], [first, third, second, last], [first, second, second, last],
    [first, second, third, last, last], [first, second, third, last.subarray(0, last.length - 1)],
  ]) {
    await assert.rejects(decryptAttachmentParts(parts, desc, IDENTITY, () => {}), AttachmentError);
  }
  await assert.rejects(decryptAttachmentParts(
    [first, second, third, last], { ...desc, ciphertext_sha256: "00".repeat(32) }, IDENTITY, () => {},
  ), AttachmentError);
});

test("rejects malformed descriptor fields", async () => {
  const [, desc] = await seal(DATA);
  for (const change of [
    { attachment_id: "x" }, { storage_id: "x" }, { group_id: "\x00" }, { group_id: "\ud800" },
    { filename: "../file.mp4" }, { filename: "\ud800" }, { mime_type: "video/mp4\n" }, { mime_type: "image/png" },
    { format_version: 2 }, { plaintext_bytes: true }, { chunk_count: 2 }, { chunk_bytes: 1 }, { ciphertext_bytes: 100 },
    { key: "AB".repeat(32) }, { key: "a".repeat(63) + "\n" }, { nonce_prefix: "" }, { ciphertext_sha256: null }, { extra: 0 },
  ]) assert.throws(() => parseAttachmentDescriptor({ ...desc, ...change }), AttachmentError);
  const { key: _key, ...missing } = desc;
  assert.throws(() => parseAttachmentDescriptor(missing), AttachmentError);
  assert.throws(() => parseAttachmentDescriptor(null), AttachmentError);
});

test("cancellation stops Blob consumption and plaintext delivery", async () => {
  const source = new SlicedBlob([new Uint8Array(CHUNK), DATA]);
  const controller = new AbortController();
  let writes = 0;
  await assert.rejects(encryptAttachmentBlob(source, metadata(source.size), () => {
    writes++;
    controller.abort();
  }, controller.signal), { name: "AbortError" });
  assert.equal(writes, 1);
  const [wire, desc] = await seal(DATA);
  await assert.rejects(decryptAttachmentBlob(new Blob([new Uint8Array(wire)]), desc, IDENTITY, () => assert.fail(), controller.signal),
    { name: "AbortError" });
  const decryptController = new AbortController();
  const sender = new AttachmentEncryptor(metadata(CHUNK + DATA.length));
  const first = await sender.encryptChunk(new Uint8Array(CHUNK));
  const second = await sender.encryptChunk(DATA);
  let read = 0;
  function* parts(): Generator<Uint8Array> {
    read++;
    yield first;
    read++;
    yield second;
  }
  await assert.rejects(decryptAttachmentParts(parts(), sender.descriptor(STORE), IDENTITY, () => decryptController.abort(),
    decryptController.signal), { name: "AbortError" });
  assert.equal(read, 1);
  await assert.rejects(encryptAttachmentBlob(new Blob([DATA]), metadata(DATA.length + 1), () => assert.fail()), AttachmentError);
});

interface Vector {
  metadata: AttachmentMetadata;
  key: string;
  nonce_prefix: string;
  storage_id: string;
  tail_plaintext: string;
  part_sha256: string[];
  ciphertext_sha256: string;
  single_ciphertext?: string;
  prefix_fill?: number;
}

test("deterministic shared vectors and nonce counter encoding", async (t) => {
  const vectors = JSON.parse(readFileSync(new URL("attachment_vectors.json", import.meta.url), "utf-8")) as Vector[];
  for (const vector of vectors) {
    const mock = t.mock.method(globalThis.crypto, "getRandomValues", (destination: Uint8Array) => {
      destination.set(fromPythonHex(destination.length === 32 ? vector.key : vector.nonce_prefix));
      return destination;
    });
    const sender = new AttachmentEncryptor(vector.metadata);
    mock.mock.restore();
    const tail = fromPythonHex(vector.tail_plaintext);
    const chunks = vector.prefix_fill === undefined ? [tail] : [new Uint8Array(CHUNK).fill(vector.prefix_fill), tail];
    const parts: Uint8Array[] = [];
    for (const chunk of chunks) parts.push(await sender.encryptChunk(chunk));
    assert.deepEqual(parts.map((part) => bytesToHex(sha256(part))), vector.part_sha256);
    assert.equal(sender.finish(), vector.ciphertext_sha256);
    if (vector.single_ciphertext !== undefined) assert.equal(bytesToHex(parts[0]!), vector.single_ciphertext);
    const descriptor = sender.descriptor(vector.storage_id);
    await decryptAttachmentParts(parts, descriptor, vector.metadata, (chunk, number) => {
      assert(equalBytes(chunk, chunks[number - 1]!));
    });
  }
});

test("incremental plaintext sources are backpressured and closed on cancellation", async () => {
  const block = new Uint8Array(CHUNK);
  const input = metadata(CHUNK + DATA.length);
  const parts: Uint8Array[] = [];
  async function* source(): AsyncGenerator<Uint8Array> {
    yield block;
    assert.equal(parts.length, 1);
    yield DATA;
  }
  const sender = await encryptAttachmentChunks(source(), input, (part, number) => {
    assert.equal(number, parts.length + 1);
    parts.push(part);
  });
  await decryptAttachmentParts(parts, sender.descriptor(STORE), input, (chunk, number) => {
    assert.deepEqual(chunk, number === 1 ? block : DATA);
  });
  await assert.rejects(encryptAttachmentChunks([block], input, () => {}), AttachmentError);
  await assert.rejects(encryptAttachmentChunks([block, DATA, new Uint8Array()], input, () => {}), AttachmentError);

  const controller = new AbortController();
  let closed = false;
  async function* interrupted(): AsyncGenerator<Uint8Array> {
    try {
      yield block;
      assert.fail("Cancellation must stop the source before the next read");
    } finally {
      closed = true;
    }
  }
  await assert.rejects(encryptAttachmentChunks(interrupted(), input, () => controller.abort(), controller.signal),
    { name: "AbortError" });
  assert(closed);
});

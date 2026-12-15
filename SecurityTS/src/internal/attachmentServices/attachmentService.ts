import { bytesToHex, concatBytes, equalBytes, fromPythonHex, uint32, utf8 } from "../bytes.ts";
import { randomBytes, sha256 } from "../crypto.ts";

export const ATTACHMENT_FORMAT_VERSION = 1;
export const MAX_ATTACHMENT_PLAINTEXT = 5_000_000_000;
export const DEFAULT_ATTACHMENT_CHUNK_BYTES = 8 * 1024 ** 2;
const MIN_CHUNK_BYTES = 5 * 1024 ** 2;
const MAX_CHUNK_BYTES = 32 * 1024 ** 2;
const HEADER_BYTES = 32;
const CHUNK_OVERHEAD = 20;
const DOMAIN = utf8("discord2.0 attachment\x00");
const MAGIC = utf8("D2AT");

export class AttachmentError extends Error {}

export interface AttachmentIdentity {
  readonly group_id: string;
  readonly attachment_id: string;
}

export type AttachmentType = "image" | "video";

export interface AttachmentMetadata extends AttachmentIdentity {
  readonly filename: string;
  readonly mime_type: string;
  readonly attachment_type: AttachmentType;
  readonly plaintext_bytes: number;
  readonly chunk_bytes: number;
}

export interface AttachmentDescriptor extends AttachmentMetadata {
  readonly format_version: typeof ATTACHMENT_FORMAT_VERSION;
  readonly storage_id: string;
  readonly ciphertext_bytes: number;
  readonly chunk_count: number;
  readonly key: string;
  readonly nonce_prefix: string;
  readonly ciphertext_sha256: string;
}

const DESCRIPTOR_FIELDS = new Set([
  "format_version", "group_id", "attachment_id", "storage_id", "filename", "mime_type", "attachment_type",
  "plaintext_bytes", "ciphertext_bytes", "chunk_bytes", "chunk_count", "key", "nonce_prefix", "ciphertext_sha256",
]);

function integer(value: unknown, low: number, high: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < low || value > high) {
    throw new AttachmentError("Invalid attachment integer");
  }
  return value;
}

function uuid(value: unknown): string {
  if (typeof value !== "string" || value.length !== 36 || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value)) {
    throw new AttachmentError("Invalid attachment UUID");
  }
  return value;
}

function text(value: unknown, limit: number): string {
  if (typeof value === "string" && value.length > 0 && value.length <= limit) {
    try {
      if (utf8(value).length <= limit) return value;
    } catch {
      // Invalid Unicode must fail rather than being replaced by U+FFFD.
    }
  }
  throw new AttachmentError("Invalid attachment text");
}

function binaryHex(value: unknown, bytes: number): string {
  if (typeof value !== "string" || value.length !== 2 * bytes || /[^0-9a-f]/.test(value)) {
    throw new AttachmentError("Invalid attachment binary field");
  }
  return value;
}

export class AttachmentLayout {
  readonly plaintextBytes: number;
  readonly chunkBytes: number;

  constructor(plaintextBytes: number, chunkBytes = DEFAULT_ATTACHMENT_CHUNK_BYTES) {
    this.plaintextBytes = integer(plaintextBytes, 1, MAX_ATTACHMENT_PLAINTEXT);
    this.chunkBytes = integer(chunkBytes, MIN_CHUNK_BYTES, MAX_CHUNK_BYTES);
    Object.freeze(this);
  }

  get chunkCount(): number {
    return Math.ceil(this.plaintextBytes / this.chunkBytes);
  }

  get ciphertextBytes(): number {
    return this.plaintextBytes + HEADER_BYTES + this.chunkCount * CHUNK_OVERHEAD;
  }

  plaintextPartBytes(index: number): number {
    integer(index, 0, this.chunkCount - 1);
    return Math.min(this.chunkBytes, this.plaintextBytes - index * this.chunkBytes);
  }

  /** The half-open ciphertext interval for a zero-based part index. */
  partRange(index: number): readonly [number, number] {
    const length = this.plaintextPartBytes(index);
    const start = index * (this.chunkBytes + CHUNK_OVERHEAD) + (index ? HEADER_BYTES : 0);
    return [start, start + length + CHUNK_OVERHEAD + (index === 0 ? HEADER_BYTES : 0)];
  }
}

function identity(fields: Readonly<Record<string, unknown>>): AttachmentIdentity {
  const group = text(fields.group_id, 4096);
  if (group.includes("\x00")) throw new AttachmentError("Invalid attachment group");
  return { group_id: group, attachment_id: uuid(fields.attachment_id) };
}

function metadata(fields: Readonly<Record<string, unknown>>, layout: AttachmentLayout): AttachmentMetadata {
  const attachment = identity(fields);
  const filename = text(fields.filename, 255);
  if (filename === "." || filename === ".." || /[\x00-\x1f\x7f/\\]/.test(filename)) {
    throw new AttachmentError("Invalid attachment filename");
  }
  const kind = fields.attachment_type;
  if (kind !== "image" && kind !== "video") throw new AttachmentError("Invalid attachment type");
  const mime = text(fields.mime_type, 127);
  const [type, subtype, ...extra] = mime.split("/");
  if (type !== kind || !subtype || !/^[a-z0-9]/.test(subtype) || /[^a-z0-9!#$&^_.+-]/.test(subtype) || extra.length) {
    throw new AttachmentError("Invalid attachment MIME type");
  }
  return {
    ...attachment, filename, mime_type: mime, attachment_type: kind,
    plaintext_bytes: layout.plaintextBytes, chunk_bytes: layout.chunkBytes,
  };
}

/** Validate the decoded object before fetching or decrypting any ciphertext. */
export function parseAttachmentDescriptor(value: unknown): AttachmentDescriptor {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new AttachmentError("Expected an attachment descriptor");
  }
  const fields = value as Readonly<Record<string, unknown>>;
  const names = Reflect.ownKeys(fields);
  if (names.length !== DESCRIPTOR_FIELDS.size || names.some((name) => typeof name !== "string" || !DESCRIPTOR_FIELDS.has(name))) {
    throw new AttachmentError("Invalid attachment descriptor fields");
  }
  integer(fields.format_version, ATTACHMENT_FORMAT_VERSION, ATTACHMENT_FORMAT_VERSION);
  const layout = new AttachmentLayout(
    integer(fields.plaintext_bytes, 1, MAX_ATTACHMENT_PLAINTEXT), integer(fields.chunk_bytes, MIN_CHUNK_BYTES, MAX_CHUNK_BYTES),
  );
  return Object.freeze({
    ...metadata(fields, layout), format_version: ATTACHMENT_FORMAT_VERSION, storage_id: uuid(fields.storage_id),
    ciphertext_bytes: integer(fields.ciphertext_bytes, layout.ciphertextBytes, layout.ciphertextBytes),
    chunk_count: integer(fields.chunk_count, layout.chunkCount, layout.chunkCount),
    key: binaryHex(fields.key, 32), nonce_prefix: binaryHex(fields.nonce_prefix, 8),
    ciphertext_sha256: binaryHex(fields.ciphertext_sha256, 32),
  });
}

function header(attachment: AttachmentIdentity, prefix: Uint8Array): Uint8Array {
  return concatBytes(MAGIC, uint32(ATTACHMENT_FORMAT_VERSION), fromPythonHex(attachment.attachment_id.replaceAll("-", "")), prefix);
}

function cipherParams(
  attachment: AttachmentIdentity, layout: AttachmentLayout, fileHeader: Uint8Array, prefix: Uint8Array,
  index: number, frame: Uint8Array,
): AesGcmParams {
  const group = utf8(attachment.group_id);
  const size = new Uint8Array(8);
  new DataView(size.buffer).setBigUint64(0, BigInt(layout.plaintextBytes));
  return {
    name: "AES-GCM", tagLength: 128, iv: new Uint8Array(concatBytes(prefix, uint32(index))),
    additionalData: new Uint8Array(concatBytes(
      DOMAIN, fileHeader, uint32(group.length), group, size, uint32(layout.chunkBytes), uint32(layout.chunkCount), uint32(index), frame,
    )),
  };
}

/** Single-use sender. Each successful call emits the next immutable-by-contract wire part. */
export class AttachmentEncryptor {
  readonly #metadata: AttachmentMetadata;
  readonly #layout: AttachmentLayout;
  readonly #key: Uint8Array<ArrayBuffer>;
  readonly #prefix: Uint8Array;
  readonly #header: Uint8Array;
  readonly #hash = sha256.create();
  #nextIndex = 0;
  #busy = false;
  #failed = false;
  #digest?: string;
  #cryptoKey?: CryptoKey;

  constructor(input: AttachmentMetadata) {
    this.#layout = new AttachmentLayout(input.plaintext_bytes, input.chunk_bytes);
    this.#metadata = metadata({ ...input }, this.#layout);
    this.#key = new Uint8Array(randomBytes(32));
    this.#prefix = randomBytes(8);
    this.#header = header(this.#metadata, this.#prefix);
  }

  async encryptChunk(plaintext: Uint8Array): Promise<Uint8Array> {
    if (this.#busy || this.#failed || this.#nextIndex >= this.#layout.chunkCount) {
      throw new AttachmentError("Attachment encryptor is busy or closed");
    }
    const index = this.#nextIndex;
    if (plaintext.length !== this.#layout.plaintextPartBytes(index)) {
      throw new AttachmentError("Incorrect plaintext chunk size");
    }
    this.#busy = true;
    try {
      const source = new Uint8Array(plaintext);
      const frame = uint32(source.length);
      this.#cryptoKey ??= await crypto.subtle.importKey("raw", this.#key, "AES-GCM", false, ["encrypt"]);
      const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
        cipherParams(this.#metadata, this.#layout, this.#header, this.#prefix, index, frame), this.#cryptoKey, source,
      ));
      const part = index === 0 ? concatBytes(this.#header, frame, ciphertext) : concatBytes(frame, ciphertext);
      this.#hash.update(part);
      this.#nextIndex++;
      return part;
    } catch (cause) {
      this.#failed = true;
      throw cause;
    } finally {
      this.#busy = false;
    }
  }

  finish(): string {
    if (this.#busy || this.#failed || this.#nextIndex !== this.#layout.chunkCount) {
      throw new AttachmentError("Attachment encryption is incomplete");
    }
    return this.#digest ??= bytesToHex(this.#hash.digest());
  }

  descriptor(storageId: string): AttachmentDescriptor {
    return Object.freeze({
      ...this.#metadata, format_version: ATTACHMENT_FORMAT_VERSION, storage_id: uuid(storageId),
      ciphertext_bytes: this.#layout.ciphertextBytes, chunk_count: this.#layout.chunkCount,
      key: bytesToHex(this.#key), nonce_prefix: bytesToHex(this.#prefix), ciphertext_sha256: this.finish(),
    });
  }
}

type PartSink = (part: Uint8Array, partNumber: number) => void | Promise<void>;

/** Encrypt one plaintext chunk per iteration. The caller retains emitted ciphertext for retries. */
export async function encryptAttachmentChunks(
  source: Iterable<Uint8Array> | AsyncIterable<Uint8Array>, input: AttachmentMetadata,
  writePart: PartSink, signal?: AbortSignal,
): Promise<AttachmentEncryptor> {
  signal?.throwIfAborted();
  const layout = new AttachmentLayout(input.plaintext_bytes, input.chunk_bytes);
  const sender = new AttachmentEncryptor(input);
  let index = 0;
  for await (const plaintext of source) {
    signal?.throwIfAborted();
    if (index >= layout.chunkCount) throw new AttachmentError("Unexpected extra plaintext chunk");
    const part = await sender.encryptChunk(plaintext);
    signal?.throwIfAborted();
    await writePart(part, ++index);
    signal?.throwIfAborted();
  }
  signal?.throwIfAborted();
  sender.finish();
  return sender;
}

export async function encryptAttachmentBlob(
  source: Blob, input: AttachmentMetadata, writePart: PartSink, signal?: AbortSignal,
): Promise<AttachmentEncryptor> {
  signal?.throwIfAborted();
  const layout = new AttachmentLayout(input.plaintext_bytes, input.chunk_bytes);
  if (source.size !== layout.plaintextBytes) throw new AttachmentError("Incorrect plaintext size");
  async function* chunks(): AsyncGenerator<Uint8Array> {
    for (let index = 0; index < layout.chunkCount; index++) {
      signal?.throwIfAborted();
      const start = index * layout.chunkBytes;
      yield new Uint8Array(await source.slice(start, start + layout.plaintextPartBytes(index)).arrayBuffer());
    }
  }
  return encryptAttachmentChunks(chunks(), input, writePart, signal);
}

class AttachmentOpener {
  readonly layout: AttachmentLayout;
  readonly #prefix: Uint8Array;
  readonly #header: Uint8Array;
  readonly #descriptor: AttachmentDescriptor;
  #key?: CryptoKey;

  constructor(descriptor: AttachmentDescriptor, expected: AttachmentIdentity) {
    if (descriptor.group_id !== expected.group_id || descriptor.attachment_id !== expected.attachment_id) {
      throw new AttachmentError("Attachment identity or group mismatch");
    }
    this.layout = new AttachmentLayout(descriptor.plaintext_bytes, descriptor.chunk_bytes);
    this.#descriptor = descriptor;
    this.#prefix = fromPythonHex(descriptor.nonce_prefix);
    this.#header = header(descriptor, this.#prefix);
  }

  async decrypt(index: number, part: Uint8Array): Promise<Uint8Array> {
    const [start, end] = this.layout.partRange(index);
    if (part.length !== end - start) throw new AttachmentError("Incorrect ciphertext part size");
    const offset = index === 0 ? HEADER_BYTES : 0;
    if (index === 0 && !equalBytes(part.subarray(0, offset), this.#header)) {
      throw new AttachmentError("Invalid attachment header");
    }
    const frame = uint32(this.layout.plaintextPartBytes(index));
    if (!equalBytes(frame, part.subarray(offset, offset + 4))) throw new AttachmentError("Invalid attachment frame");
    const ciphertext = new Uint8Array(part.subarray(offset + 4));
    this.#key ??= await crypto.subtle.importKey(
      "raw", new Uint8Array(fromPythonHex(this.#descriptor.key)), "AES-GCM", false, ["decrypt"],
    );
    try {
      return new Uint8Array(await crypto.subtle.decrypt(
        cipherParams(this.#descriptor, this.layout, this.#header, this.#prefix, index, frame), this.#key, ciphertext,
      ));
    } catch {
      throw new AttachmentError("Attachment chunk authentication failed");
    }
  }
}

/** Authenticate one addressed part, for example a bounded ciphertext range. */
export async function decryptAttachmentChunk(
  descriptor: AttachmentDescriptor, expected: AttachmentIdentity, index: number, part: Uint8Array,
): Promise<Uint8Array> {
  return new AttachmentOpener(parseAttachmentDescriptor(descriptor), expected).decrypt(index, part);
}

/** Consume one complete wire part at a time. Retain the destination only on success. */
export async function decryptAttachmentParts(
  source: Iterable<Uint8Array> | AsyncIterable<Uint8Array>, descriptor: AttachmentDescriptor,
  expected: AttachmentIdentity, writeChunk: PartSink, signal?: AbortSignal,
): Promise<void> {
  signal?.throwIfAborted();
  const valid = parseAttachmentDescriptor(descriptor);
  const opener = new AttachmentOpener(valid, expected);
  const digest = sha256.create();
  let index = 0;
  for await (const part of source) {
    signal?.throwIfAborted();
    if (index >= opener.layout.chunkCount) throw new AttachmentError("Unexpected extra attachment part");
    // Hash and authenticate the same snapshot before the caller can reuse its buffer.
    const [start, end] = opener.layout.partRange(index);
    if (part.length !== end - start) throw new AttachmentError("Incorrect ciphertext part size");
    const snapshot = new Uint8Array(part);
    digest.update(snapshot);
    const plaintext = await opener.decrypt(index, snapshot);
    signal?.throwIfAborted();
    await writeChunk(plaintext, ++index);
    signal?.throwIfAborted();
  }
  signal?.throwIfAborted();
  if (index !== opener.layout.chunkCount || !equalBytes(digest.digest(), fromPythonHex(valid.ciphertext_sha256))) {
    throw new AttachmentError("Attachment ciphertext completeness or digest check failed");
  }
}

export async function decryptAttachmentBlob(
  source: Blob, descriptor: AttachmentDescriptor, expected: AttachmentIdentity, writeChunk: PartSink, signal?: AbortSignal,
): Promise<void> {
  signal?.throwIfAborted();
  const valid = parseAttachmentDescriptor(descriptor);
  const layout = new AttachmentLayout(valid.plaintext_bytes, valid.chunk_bytes);
  if (source.size !== layout.ciphertextBytes) throw new AttachmentError("Incorrect ciphertext size");
  async function* parts(): AsyncGenerator<Uint8Array> {
    for (let index = 0; index < layout.chunkCount; index++) {
      signal?.throwIfAborted();
      const [start, end] = layout.partRange(index);
      yield new Uint8Array(await source.slice(start, end).arrayBuffer());
    }
  }
  await decryptAttachmentParts(parts(), valid, expected, writeChunk, signal);
}

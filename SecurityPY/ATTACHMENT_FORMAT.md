# Encrypted attachment format version 1

SecurityPY and SecurityTS implement the same format for images and videos. The sender encrypts the file locally and gives the media API only the reservation fields and ciphertext parts. The recipient gets the descriptor from an authenticated, encrypted group message or encrypted personal history. The descriptor contains the attachment key and presentation metadata and must be kept out of logs and upload requests.

## Attachment identity and upload sequence

1. Read the current limits from `GET /api/groups/{group_id}/attachments`. Pick a fresh sender-generated UUID for the attachment and use it as `reservation_id` in the upload API. Use the canonical lowercase hyphenated UUID as `attachment_id` in the encryption API.
2. Encrypt once with the selected layout and stage the output parts in order. For large browser files, use an application-managed bounded-memory sink backed by local storage. Use `finish()` to get the SHA-256 digest of the emitted parts.
3. Send `reservation_id`, `format_version`, `chunk_bytes`, `plaintext_bytes`, `ciphertext_bytes`, and `ciphertext_sha256` in the reservation request. The API assigns its own UUID, recorded as `storage_id` in the encrypted descriptor. It is the UUID used in the API's upload, status, completion, and retrieval paths.
4. Upload the staged parts with one-based part numbers, verify completion, and call `descriptor(storage_id)`. Place that descriptor in the versioned encrypted message. The [archive integration](../README.md#encrypted-message-content-and-publication) binds the ordered storage IDs to the archived packet.

The cryptographic attachment UUID is available before the digest is computed. The storage UUID becomes available after reservation and is authenticated by the enclosing encrypted message or history. Use the group and attachment identity from the authenticated application context when opening any part.

## Descriptor

The wire descriptor is a JSON object with exactly these fields. Both parsers validate decoded values, reject unknown or missing fields, and check all derived sizes. The enclosing message codec owns JSON decoding and should reject duplicate keys before constructing the object.

| Field | Encoding |
| --- | --- |
| `format_version` | Integer `1` |
| `group_id` | Exact group identifier, 1–4096 UTF-8 bytes with no NUL |
| `attachment_id` | Sender's canonical lowercase hyphenated UUID, also used as the upload reservation ID |
| `storage_id` | Server's canonical lowercase hyphenated storage locator UUID |
| `filename` | Original basename, 1–255 UTF-8 bytes, excluding control characters U+0000–U+001F and U+007F, slashes, backslashes, and the names `.` and `..` |
| `mime_type` | Lowercase media MIME type without parameters, at most 127 ASCII bytes. Subtype starts with an ASCII letter or digit and may also contain `!#$&^_.+-` |
| `attachment_type` | `image` or `video`, matching the MIME type's top-level type |
| `plaintext_bytes` | Integer `P`, 1–5,000,000,000 |
| `chunk_bytes` | Integer `C`, 5–32 MiB inclusive. The default is 8 MiB and the backend chooses the value for new reservations |
| `chunk_count` | Integer `N = ceil(P/C)` |
| `ciphertext_bytes` | Integer `P + 32 + 20N` |
| `key` | 32 random bytes as 64 lowercase hexadecimal digits |
| `nonce_prefix` | 8 random bytes as 16 lowercase hexadecimal digits |
| `ciphertext_sha256` | 32 SHA-256 bytes as 64 lowercase hexadecimal digits |

Unpaired surrogates are invalid. The format performs no Unicode normalization. File names and MIME types are sender-provided presentation metadata and remain untrusted rendering inputs even after their message is authenticated.

## Ciphertext bytes

All integers on the wire are unsigned and big-endian. UUIDs in the header are 16 bytes in canonical network order. Each version 1 attachment starts with a 32-byte header.

| Offset | Length | Value |
| ---: | ---: | --- |
| 0 | 4 | ASCII `D2AT` |
| 4 | 4 | Version `1` as uint32 |
| 8 | 16 | Sender's attachment UUID |
| 24 | 8 | Nonce prefix |

For zero-based chunk index `i`, the plaintext length is `L = min(C, P - iC)`. The frame is `uint32(L)` followed by the AES-256-GCM ciphertext and its 16-byte authentication tag. Part 1 includes the header before its frame. Subsequent parts contain just their frame. A file that ends exactly at a chunk boundary ends with a full part, and the format rejects empty files and empty trailing chunks.

The hash input is the exact concatenation of the wire parts in order, including the file header, length fields, ciphertext, and tags. At the default 8 MiB chunk size, a 5,000,000,000-byte plaintext has 597 parts and 5,000,011,972 wire bytes. The layout APIs return half-open part ranges. Convert a range `[start, end)` to the HTTP header `Range: bytes=start-(end-1)`.

## Authentication

Generate an independent random 32-byte key and an independent random 8-byte nonce prefix for every attachment. Each 96-bit nonce is `nonce_prefix || uint32(i)`. Every index is used once under that key. The uint32 counter cannot wrap, and version 1's size limits keep the count below 1,000. The wire tag is 128 bits. [NIST SP 800-38D](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-38d.pdf), [Web Crypto AES-GCM parameters](https://developer.mozilla.org/en-US/docs/Web/API/AesGcmParams)

Associated data is the exact concatenation below. The expected 32-byte header is included for **every** chunk, including independently retrieved ranges.

```text
ASCII("discord2.0 attachment") || 0x00
|| expected_32_byte_header
|| uint32(len(group_id_utf8)) || group_id_utf8
|| uint64(P) || uint32(C) || uint32(N)
|| uint32(i) || uint32(L)
```

The receiver authenticates each exact part before releasing its plaintext. Altered headers or frame lengths fail structural validation. Modification of a chunk, tag, or authenticated metadata fails AES-GCM verification. Incorrect order or duplication at another index fails framing or authentication. Whole-attachment readers also check exact part count, EOF, and the SHA-256 digest. A single range authenticates only the addressed chunk. Consumers should treat stream output as provisional until the whole-attachment operation returns successfully and discard incomplete output on failure.

## Retries and resource use

A sender encryptor owns one key and advances its counter automatically. Stage the returned ciphertext as immutable bytes and retry the network upload using exactly those bytes. To restart encryption after losing the staged output or changing content or metadata, create a fresh attachment UUID, sender, and reservation. Do not try to restore an encryptor by reconstructing its key and counters.

Python uses bounded binary stream reads and writes. TypeScript uses `Blob.slice()`, awaited callbacks, native Web Crypto AES-GCM, and the existing Noble incremental SHA-256 implementation. Memory scales with a small number of chunks. Caller sinks must apply backpressure and avoid retaining the complete file in memory. JavaScript cancellation is cooperative around Blob reads, cryptographic calls, and writes. An in-flight browser primitive can finish before cancellation is observed. Pass the same signal into network or storage work performed by the source or sink.

The server sees ciphertext, sizes, and routing metadata. Confidentiality and authenticity of the descriptor, including the storage locator, rely on the existing authenticated encryption for the enclosing message or history. An authorized recipient can retain or share the plaintext and key. Revocation can restrict future server access and cannot erase bytes already obtained by a recipient.

## APIs and interoperability

- **Python** imports `AttachmentIdentity`, `AttachmentLayout`, `AttachmentMetadata`, `AttachmentEncryptor`, and `AttachmentDescriptor` from `SecurityPY`. Call `encrypt_chunk` or `encrypt_attachment` with bounded binary streams. Use `descriptor(storage_id).to_wire()` after staging, `parse_attachment_descriptor` on the decoded recipient object, and `decrypt_attachment_chunk` or `decrypt_attachment` to open it. Stream functions accept an optional `cancelled` callback.
- **TypeScript** imports `AttachmentLayout`, `AttachmentEncryptor`, `encryptAttachmentBlob`, `parseAttachmentDescriptor`, `decryptAttachmentChunk`, `decryptAttachmentParts`, and `decryptAttachmentBlob` from `discord2-security-ts`. Await one `encryptChunk` at a time, or provide a backpressured callback to `encryptAttachmentBlob`. Blob and parts helpers accept an optional `AbortSignal`. The chunk API uses zero-based indexes and stream callbacks receive one-based part numbers.
- Both languages verify the shared synthetic vectors in [attachment_vectors.json](../SecurityTS/tests/attachment_vectors.json). The interoperability suite also sends freshly encrypted attachments between the two public APIs and tests rejection of malformed and tampered inputs.

```sh
python -m pytest -q SecurityPY/tests/test_attachment_encryption.py
node --test SecurityTS/tests/attachmentEncryption.test.ts
npm --prefix SecurityTS run test:interop
(cd BrowserClient && npm exec -- playwright test tests/attachmentSecurity.test.ts)
```

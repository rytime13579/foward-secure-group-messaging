import {
  ATTACHMENT_FORMAT_VERSION, AttachmentLayout, decryptAttachmentChunk, decryptAttachmentParts,
  encryptAttachmentBlob, parseAttachmentDescriptor,
} from "discord2-security-ts";
import type { AttachmentDescriptor } from "discord2-security-ts";
import { BrowserAuthError, request } from "./browserAuth";

export interface AttachmentLimits {
  format_version: number;
  chunk_bytes: number;
  max_plaintext_bytes: number;
  max_message_plaintext_bytes: number;
  max_per_message: number;
  max_range_bytes: number;
}

interface UploadStatus {
  attachment_id: string;
  state: "pending" | "uploading" | "uploaded" | "committed" | "cleanup_pending" | "deleted";
  ciphertext_bytes: number;
  ciphertext_sha256: string;
  chunk_bytes: number;
  part_count: number;
  parts: { number: number; size_bytes: number }[];
}

export interface StagedAttachment {
  encryption: Omit<AttachmentDescriptor, "storage_id">;
  attempted?: true;
  storageId?: string;
}

export function parseStagedAttachments(value: unknown, groupId: string): StagedAttachment[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 100) throw new Error("Invalid local attachment staging.");
  return value.map((item: unknown) => {
    if (!item || typeof item !== "object" || !("encryption" in item) || !item.encryption
        || typeof item.encryption !== "object" || !("attachment_id" in item.encryption)) {
      throw new Error("Invalid local attachment staging.");
    }
    const storageId = "storageId" in item ? item.storageId : undefined;
    const { storage_id, ...encryption } = parseAttachmentDescriptor({
      ...item.encryption, storage_id: storageId ?? item.encryption.attachment_id,
    });
    if (groupId !== encryption.group_id) throw new Error("The staged attachment belongs to another group.");
    return {
      encryption,
      ...("attempted" in item && item.attempted === true ? { attempted: true as const } : {}),
      ...(storageId !== undefined ? { storageId: storage_id } : {}),
    };
  });
}

export interface AttachmentProgress {
  phase: "encrypting" | "uploading" | "verifying";
  fileIndex: number;
  bytes: number;
  totalBytes: number;
}

export interface AttachmentTransferOptions {
  signal?: AbortSignal;
  onProgress?: (progress: AttachmentProgress) => void;
}

export class AttachmentUploadUnavailable extends Error {}

const attachmentPath = (groupId: string) => "/api/groups/" + encodeURIComponent(groupId) + "/attachments";
const itemPath = (groupId: string, id: string) => attachmentPath(groupId) + "/" + encodeURIComponent(id);

function reservation(encryption: StagedAttachment["encryption"]) {
  return {
    reservation_id: encryption.attachment_id, format_version: encryption.format_version,
    plaintext_bytes: encryption.plaintext_bytes, ciphertext_bytes: encryption.ciphertext_bytes,
    chunk_bytes: encryption.chunk_bytes, ciphertext_sha256: encryption.ciphertext_sha256,
  };
}

function checkStatus(status: UploadStatus, encryption: StagedAttachment["encryption"]): AttachmentDescriptor {
  const descriptor = parseAttachmentDescriptor({ ...encryption, storage_id: status.attachment_id });
  if (status.ciphertext_bytes !== descriptor.ciphertext_bytes || status.chunk_bytes !== descriptor.chunk_bytes
      || status.part_count !== descriptor.chunk_count || status.ciphertext_sha256 !== descriptor.ciphertext_sha256) {
    throw new Error("The reservation does not match the staged ciphertext.");
  }
  if (status.state === "cleanup_pending" || status.state === "deleted" || status.state === "committed") {
    throw new AttachmentUploadUnavailable("The upload is no longer available for a new message. Select the file again.");
  }
  return descriptor;
}

async function binaryRequest(path: string, init: RequestInit): Promise<Response> {
  const response = await fetch(path, { credentials: "same-origin", cache: "no-store", ...init });
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    const message = response.status === 503 ? "Media storage is temporarily unavailable."
      : response.status === 404 ? "The attachment is unavailable." : "The attachment transfer could not be completed.";
    throw new BrowserAuthError(response.status, message);
  }
  return response;
}

function signalOption(signal: AbortSignal | undefined): RequestInit {
  return signal === undefined ? {} : { signal };
}

export class AttachmentClient {
  constructor(private readonly deviceId: string) {}

  private async directory(create: boolean): Promise<FileSystemDirectoryHandle> {
    if (!navigator.storage?.getDirectory) throw new Error("Local attachment staging is unavailable in this browser.");
    const root = await navigator.storage.getDirectory();
    return root.getDirectoryHandle("d2-media-" + this.deviceId, { create });
  }

  async limits(groupId: string, signal?: AbortSignal): Promise<AttachmentLimits> {
    const limits = await request<AttachmentLimits>(attachmentPath(groupId), "GET", undefined, signal);
    if (limits.format_version !== ATTACHMENT_FORMAT_VERSION) throw new Error("Unsupported attachment upload format.");
    return limits;
  }

  async stage(
    groupId: string, draftId: string, files: readonly File[], options: AttachmentTransferOptions,
  ): Promise<StagedAttachment[]> {
    const limits = await this.limits(groupId, options.signal);
    if (!files.length || files.length > limits.max_per_message
        || files.some(({ size }) => size < 1 || size > limits.max_plaintext_bytes)
        || files.reduce((sum, { size }) => sum + size, 0) > limits.max_message_plaintext_bytes) {
      throw new Error("These attachments exceed the server's message limits.");
    }
    const directory = await (await this.directory(true)).getDirectoryHandle(draftId, { create: true });
    const staged: StagedAttachment[] = [];
    try {
      for (const [fileIndex, file] of files.entries()) {
        options.signal?.throwIfAborted();
        const attachmentId = crypto.randomUUID();
        const kind = file.type.split("/")[0];
        if (kind !== "image" && kind !== "video") throw new Error("Select an image or video file.");
        const target = await directory.getFileHandle(attachmentId, { create: true });
        const writer = await target.createWritable();
        try {
          const sender = await encryptAttachmentBlob(file, {
            group_id: groupId, attachment_id: attachmentId, filename: file.name, mime_type: file.type,
            attachment_type: kind, plaintext_bytes: file.size, chunk_bytes: limits.chunk_bytes,
          }, async (part, number) => {
            await writer.write(new Uint8Array(part));
            const bytes = Math.min(number * limits.chunk_bytes, file.size);
            options.onProgress?.({ phase: "encrypting", fileIndex, bytes, totalBytes: file.size });
          }, options.signal);
          await writer.close();
          // The real storage locator is assigned by the reservation. Persist only the encryption fields here.
          const { storage_id: _localPlaceholder, ...encryption } = sender.descriptor(attachmentId);
          staged.push({ encryption });
        } catch (error) {
          await writer.abort().catch(() => {});
          throw error;
        }
      }
      return staged;
    } catch (error) {
      await this.discard(draftId).catch(() => {});
      throw error;
    }
  }

  async upload(
    draftId: string, staged: StagedAttachment, fileIndex: number, save: () => Promise<void>,
    options: AttachmentTransferOptions,
  ): Promise<AttachmentDescriptor> {
    const { encryption } = staged;
    const groupId = encryption.group_id;
    const api = attachmentPath(groupId);
    const layout = new AttachmentLayout(encryption.plaintext_bytes, encryption.chunk_bytes);
    options.signal?.throwIfAborted();
    staged.attempted = true;
    await save();
    try {
      const status = await request<UploadStatus>(
        api, "POST", reservation(encryption), options.signal,
      );
      const descriptor = checkStatus(status, encryption);
      if (staged.storageId && staged.storageId !== descriptor.storage_id) throw new Error("The upload locator changed.");
      staged.storageId = descriptor.storage_id;
      await save();
      const path = itemPath(groupId, descriptor.storage_id);
      if (status.state !== "uploaded") {
        const directory = await (await this.directory(false)).getDirectoryHandle(draftId);
        const wire = await (await directory.getFileHandle(encryption.attachment_id)).getFile();
        if (wire.size !== layout.ciphertextBytes) throw new Error("The staged attachment is incomplete.");
        const accepted = new Map(status.parts.map((part) => [part.number, part.size_bytes]));
        for (let index = 0; index < layout.chunkCount; index++) {
          options.signal?.throwIfAborted();
          const [start, end] = layout.partRange(index);
          if (accepted.get(index + 1) !== end - start) {
            options.onProgress?.({ phase: "uploading", fileIndex, bytes: start, totalBytes: layout.ciphertextBytes });
            const response = await binaryRequest(path + "/parts/" + (index + 1), {
              method: "PUT", headers: { "X-Chat-CSRF": "1", "Content-Type": "application/octet-stream" },
              body: wire.slice(start, end), ...signalOption(options.signal),
            });
            await response.body?.cancel();
          }
          options.onProgress?.({ phase: "uploading", fileIndex, bytes: end, totalBytes: layout.ciphertextBytes });
        }
      }
      options.onProgress?.({
        phase: "verifying", fileIndex, bytes: layout.ciphertextBytes, totalBytes: layout.ciphertextBytes,
      });
      const completed = await request<UploadStatus>(path + "/complete", "POST", undefined, options.signal);
      const verified = checkStatus(completed, encryption);
      if (completed.state !== "uploaded" || verified.storage_id !== descriptor.storage_id) {
        throw new Error("The verified upload does not match its reservation.");
      }
      return verified;
    } catch (error) {
      if (error instanceof BrowserAuthError && error.status === 410) {
        throw new AttachmentUploadUnavailable("The upload expired or was cancelled. Select the file again.");
      }
      throw error;
    }
  }

  async cancel(staged: StagedAttachment): Promise<void> {
    if (!staged.attempted) return;
    const { encryption } = staged;
    try {
      const id = staged.storageId ?? (await request<UploadStatus>(
        attachmentPath(encryption.group_id), "POST", reservation(encryption),
      )).attachment_id;
      await request(itemPath(encryption.group_id, id), "DELETE");
    } catch (error) {
      // A removed device cannot cancel server state. The reservation expires through normal cleanup.
      if (!(error instanceof BrowserAuthError) || ![403, 404, 410].includes(error.status)) throw error;
    }
  }

  async discard(draftId: string): Promise<void> {
    if (!navigator.storage?.getDirectory) return;
    try {
      await (await this.directory(false)).removeEntry(draftId, { recursive: true });
    } catch (error) {
      if (!(error instanceof DOMException) || error.name !== "NotFoundError") throw error;
    }
  }

  async download(
    groupId: string, descriptor: AttachmentDescriptor,
    write: (chunk: Uint8Array, partNumber: number) => void | Promise<void>, signal?: AbortSignal,
  ): Promise<void> {
    const valid = parseAttachmentDescriptor(descriptor);
    if (valid.group_id !== groupId) throw new Error("The attachment belongs to another group.");
    const response = await binaryRequest(itemPath(groupId, valid.storage_id) + "/content", signalOption(signal));
    const layout = new AttachmentLayout(valid.plaintext_bytes, valid.chunk_bytes);
    if (response.status !== 200 || response.headers.get("Content-Length") !== String(layout.ciphertextBytes)) {
      await response.body?.cancel();
      throw new Error("Unexpected attachment response length.");
    }
    function* partSizes(): Generator<number> {
      for (let index = 0; index < layout.chunkCount; index++) {
        const [start, end] = layout.partRange(index);
        yield end - start;
      }
    }
    await decryptAttachmentParts(readParts(response, partSizes(), signal), valid,
      { group_id: groupId, attachment_id: valid.attachment_id }, write, signal);
  }

  async downloadPart(
    groupId: string, descriptor: AttachmentDescriptor, index: number, signal?: AbortSignal,
  ): Promise<Uint8Array> {
    const valid = parseAttachmentDescriptor(descriptor);
    if (valid.group_id !== groupId) throw new Error("The attachment belongs to another group.");
    const limits = await request<AttachmentLimits>(attachmentPath(groupId), "GET", undefined, signal);
    if (!Number.isSafeInteger(limits.max_range_bytes) || limits.max_range_bytes < 1) {
      throw new Error("Invalid attachment range limit.");
    }
    const [start, end] = new AttachmentLayout(valid.plaintext_bytes, valid.chunk_bytes).partRange(index);
    const part = new Uint8Array(end - start);
    for (let offset = start; offset < end;) {
      const next = Math.min(end, offset + limits.max_range_bytes);
      const response = await binaryRequest(itemPath(groupId, valid.storage_id) + "/content", {
        headers: { Range: "bytes=" + offset + "-" + (next - 1) }, ...signalOption(signal),
      });
      if (response.status !== 206 || response.headers.get("Content-Range")
          !== "bytes " + offset + "-" + (next - 1) + "/" + valid.ciphertext_bytes) {
        await response.body?.cancel();
        throw new Error("Unexpected attachment byte range.");
      }
      for await (const piece of readParts(response, [next - offset], signal)) part.set(piece, offset - start);
      offset = next;
    }
    signal?.throwIfAborted();
    const plaintext = await decryptAttachmentChunk(valid, { group_id: groupId, attachment_id: valid.attachment_id }, index, part);
    signal?.throwIfAborted();
    return plaintext;
  }
}

async function* readParts(response: Response, sizes: Iterable<number>, signal?: AbortSignal): AsyncGenerator<Uint8Array> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error("Missing attachment body.");
  let remaining: Uint8Array = new Uint8Array();
  try {
    for (const size of sizes) {
      const part = new Uint8Array(size);
      let offset = 0;
      while (offset < size) {
        signal?.throwIfAborted();
        if (!remaining.length) {
          const next = await reader.read();
          if (next.done) throw new Error("The attachment download was truncated.");
          remaining = next.value;
        }
        const take = Math.min(remaining.length, size - offset);
        part.set(remaining.subarray(0, take), offset);
        offset += take;
        remaining = remaining.subarray(take);
      }
      yield part;
    }
    if (remaining.length || !(await reader.read()).done) throw new Error("Unexpected bytes after the attachment.");
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

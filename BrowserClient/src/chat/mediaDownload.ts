import { BLOB_DOWNLOAD_BYTES, checkMediaBytes } from "./mediaFormats";
import type { MediaType } from "./mediaFormats";

export type ReadMedia = (
  consume: (chunk: Uint8Array) => Promise<void>, signal: AbortSignal,
) => Promise<void>;

export type SaveFilePicker = (options: { suggestedName: string }) => Promise<FileSystemFileHandle>;

export function filePicker(): SaveFilePicker | undefined {
  const browser = window as Window & { showSaveFilePicker?: SaveFilePicker };
  return browser.showSaveFilePicker?.bind(browser);
}

async function consumeMedia(
  read: ReadMedia, type: MediaType, size: number, write: (chunk: Uint8Array<ArrayBuffer>) => Promise<void>,
  onProgress: (bytes: number) => void, signal: AbortSignal,
): Promise<void> {
  let written = 0;
  await read(async (chunk) => {
    signal.throwIfAborted();
    if (written === 0) checkMediaBytes(chunk, type);
    if (written + chunk.length > size) throw new Error("The attachment is larger than its verified size.");
    await write(new Uint8Array(chunk));
    written += chunk.length;
    onProgress(written);
  }, signal);
  signal.throwIfAborted();
  if (written !== size) throw new Error("The attachment download is incomplete.");
}

export async function readMediaBlob(
  read: ReadMedia, type: MediaType, size: number, onProgress: (bytes: number) => void, signal: AbortSignal,
): Promise<Blob> {
  if (size > BLOB_DOWNLOAD_BYTES) throw new Error("This attachment requires saving directly to a file.");
  const parts: BlobPart[] = [];
  await consumeMedia(read, type, size, async (chunk) => { parts.push(chunk); }, onProgress, signal);
  return new Blob(parts, { type });
}

export async function saveMediaFile(
  handle: FileSystemFileHandle, read: ReadMedia, type: MediaType, size: number,
  onProgress: (bytes: number) => void, signal: AbortSignal,
): Promise<void> {
  signal.throwIfAborted();
  const writer = await handle.createWritable();
  try {
    await consumeMedia(read, type, size, (chunk) => writer.write(chunk), onProgress, signal);
    await writer.close();
  } catch (error) {
    // The destination is replaced only when the writable stream is closed successfully.
    await writer.abort().catch(() => {});
    throw error;
  }
}

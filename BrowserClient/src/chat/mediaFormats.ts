const formats = {
  "image/jpeg": { label: "JPEG image", extensions: [".jpg", ".jpeg"] },
  "image/png": { label: "PNG image", extensions: [".png"] },
  "image/webp": { label: "WebP image", extensions: [".webp"] },
  "image/gif": { label: "GIF image", extensions: [".gif"] },
  "image/avif": { label: "AVIF image", extensions: [".avif"] },
  "video/mp4": { label: "MP4 video", extensions: [".mp4", ".m4v"] },
  "video/webm": { label: "WebM video", extensions: [".webm"] },
} as const;

export type MediaType = keyof typeof formats;
export const attachmentAccept = Object.keys(formats).join(",");
export const IMAGE_PREVIEW_BYTES = 12 * 1024 ** 2;
export const BLOB_DOWNLOAD_BYTES = 32 * 1024 ** 2;
const probeBytes = 256 * 1024;
const maxPixels = 16_000_000;

export interface AttachmentSelectionLimits {
  max_plaintext_bytes: number;
  max_message_plaintext_bytes: number;
  max_per_message: number;
}

export function supportedMediaType(value: string): value is MediaType {
  return Object.hasOwn(formats, value);
}

export function mediaLabel(type: MediaType): string {
  return formats[type].label;
}

export function mediaFilename(name: string, type: MediaType): string {
  const extensions = formats[type].extensions;
  return extensions.some((extension) => name.toLowerCase().endsWith(extension)) ? name : name + extensions[0];
}

export function formatBytes(bytes: number): string {
  if (bytes < 1000) return bytes + " B";
  const unit = bytes >= 1e9 ? 3 : bytes >= 1e6 ? 2 : 1;
  return new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 }).format(bytes / 1000 ** unit)
    + " " + ["B", "KB", "MB", "GB"][unit];
}

export function validateSelection(files: readonly Pick<File, "name" | "size">[], limits: AttachmentSelectionLimits): void {
  if (files.length > limits.max_per_message) {
    throw new Error("Choose at most " + limits.max_per_message + " attachments per message.");
  }
  let total = 0;
  for (const file of files) {
    if (!Number.isSafeInteger(file.size) || file.size <= 0) throw new Error(file.name + " is empty or unreadable.");
    if (file.size > limits.max_plaintext_bytes) {
      throw new Error(file.name + " exceeds the " + formatBytes(limits.max_plaintext_bytes) + " per-file limit.");
    }
    total += file.size;
  }
  if (total > limits.max_message_plaintext_bytes) {
    throw new Error("These files exceed the " + formatBytes(limits.max_message_plaintext_bytes) + " combined limit.");
  }
}

function ascii(bytes: Uint8Array, offset: number, value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    if (bytes[offset + index] !== value.charCodeAt(index)) return false;
  }
  return true;
}

function webmHeader(bytes: Uint8Array): boolean {
  // The EBML header must name the WebM document type rather than generic Matroska.
  if (!ascii(bytes, 0, "\x1a\x45\xdf\xa3")) return false;
  const length = bytes[4];
  if (length === undefined) return false;
  let size = 0;
  let position = 4;
  for (let marker = 128; marker >= 8; marker >>= 1) {
    if ((length & marker) === 0) continue;
    size = length & (marker - 1);
    for (let rest = marker; rest < 128; rest <<= 1) size = size * 256 + (bytes[++position] ?? 0);
    break;
  }
  const end = Math.min(position + 1 + size, bytes.length);
  for (let index = position + 1; index + 7 <= end; index++) {
    if (ascii(bytes, index, "\x42\x82\x84webm")) return true;
  }
  return false;
}

function mediaType(bytes: Uint8Array): MediaType | undefined {
  if (ascii(bytes, 0, "\x89PNG\r\n\x1a\n")) return "image/png";
  if (ascii(bytes, 0, "\xff\xd8\xff")) return "image/jpeg";
  if (ascii(bytes, 0, "GIF87a") || ascii(bytes, 0, "GIF89a")) return "image/gif";
  if (ascii(bytes, 0, "RIFF") && ascii(bytes, 8, "WEBPVP8")) return "image/webp";
  if (webmHeader(bytes)) return "video/webm";
  if (bytes.length < 16 || !ascii(bytes, 4, "ftyp")) return undefined;
  const boundary = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0);
  if (boundary < 16 || boundary > bytes.length || boundary % 4 !== 0) return undefined;
  let mp4 = false;
  for (let offset = 8; offset < boundary; offset += 4) {
    if (offset === 12) continue; // The minor version is an integer, not a brand.
    if (ascii(bytes, offset, "avif") || ascii(bytes, offset, "avis")) return "image/avif";
    if (["isom", "iso2", "iso4", "iso5", "iso6", "mp41", "mp42", "avc1", "M4V ", "dash"]
      .some((brand) => ascii(bytes, offset, brand))) mp4 = true;
  }
  return mp4 ? "video/mp4" : undefined;
}

export function checkMediaBytes(bytes: Uint8Array, expected: MediaType): void {
  if (mediaType(bytes.subarray(0, probeBytes)) !== expected) {
    throw new Error("The file content does not match its declared media format.");
  }
}

function dimensionsFit(width: number, height: number): boolean {
  return width > 0 && height > 0 && width * height <= maxPixels;
}

function jpegPreview(bytes: Uint8Array, view: DataView): boolean {
  for (let offset = 2; offset + 4 <= bytes.length;) {
    if (bytes[offset] !== 0xff) break;
    if (bytes[offset + 1] === 0xff) { offset++; continue; }
    const marker = bytes[offset + 1]!;
    if (marker === 0xda || marker === 0xd9) break;
    const size = view.getUint16(offset + 2);
    if (size < 2 || offset + 2 + size > bytes.length) break;
    if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker) && size >= 8) {
      return dimensionsFit(view.getUint16(offset + 7), view.getUint16(offset + 5));
    }
    offset += 2 + size;
  }
  return false;
}

function avifPreview(bytes: Uint8Array, view: DataView): boolean {
  let count = 0;
  function inspect(from: number, to: number, depth: number): boolean {
    for (let offset = from; offset + 8 <= to;) {
      const size = view.getUint32(offset);
      if (size < 8) return false;
      const end = offset + size;
      if (end > to) return false;
      if (depth === 3 && ascii(bytes, offset + 4, "ispe")) {
        if (size < 20 || !dimensionsFit(view.getUint32(offset + 12), view.getUint32(offset + 16))) return false;
        count++;
      } else if (depth < 3 && ascii(bytes, offset + 4, ["meta", "iprp", "ipco"][depth]!)) {
        if (!inspect(offset + (depth === 0 ? 12 : 8), end, depth + 1)) return false;
        if (depth === 0) return true;
      }
      offset = end;
    }
    return true;
  }
  return inspect(0, bytes.length, 0) && count > 0;
}

export async function imagePreviewFits(blob: Blob): Promise<boolean> {
  if (blob.size > IMAGE_PREVIEW_BYTES) return false;
  const bytes = new Uint8Array(await blob.slice(0, probeBytes).arrayBuffer());
  const view = new DataView(bytes.buffer);
  switch (mediaType(bytes)) {
    case "image/png":
      return bytes.length >= 24 && ascii(bytes, 12, "IHDR")
        && dimensionsFit(view.getUint32(16), view.getUint32(20));
    case "image/gif":
      return bytes.length >= 10 && dimensionsFit(view.getUint16(6, true), view.getUint16(8, true));
    case "image/jpeg":
      return jpegPreview(bytes, view);
    case "image/webp":
      if (bytes.length < 30) return false;
      if (ascii(bytes, 12, "VP8X")) {
        const uint24 = (offset: number) => view.getUint16(offset, true) | (view.getUint8(offset + 2) << 16);
        return dimensionsFit(1 + uint24(24), 1 + uint24(27));
      }
      if (ascii(bytes, 12, "VP8L") && bytes[20] === 0x2f) {
        const packed = view.getUint32(21, true);
        return dimensionsFit(1 + (packed & 0x3fff), 1 + ((packed >> 14) & 0x3fff));
      }
      return ascii(bytes, 12, "VP8 ") && ascii(bytes, 23, "\x9d\x01\x2a")
        && dimensionsFit(view.getUint16(26, true) & 0x3fff, view.getUint16(28, true) & 0x3fff);
    case "image/avif":
      return avifPreview(bytes, view);
    default:
      return false;
  }
}

export async function selectMedia(file: File): Promise<{ file: File; type: MediaType; preview: boolean }> {
  const sample = new Uint8Array(await file.slice(0, probeBytes).arrayBuffer());
  const type = mediaType(sample);
  if (!type || (file.type && file.type !== "application/octet-stream" && file.type !== type)) {
    throw new Error(file.name + " is not a supported JPEG, PNG, WebP, GIF, AVIF, MP4, or WebM file.");
  }
  const verified = file.type === type ? file : new File([file], file.name, { type, lastModified: file.lastModified });
  return { file: verified, type, preview: type.startsWith("image/") && await imagePreviewFits(verified) };
}

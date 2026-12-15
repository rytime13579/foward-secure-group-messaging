import { createRoot } from "react-dom/client";
import { AttachmentEncryptor, AttachmentLayout } from "discord2-security-ts";
import type { AttachmentDescriptor } from "discord2-security-ts";
import { ReceivedMedia } from "../src/ReceivedMedia";
import { AttachmentClient } from "../src/chat/attachmentClient";

export { filePicker, readMediaBlob, saveMediaFile } from "../src/chat/mediaDownload";
export { selectMedia, validateSelection } from "../src/chat/mediaFormats";

const groupId = "viewer-test-group";
const client = new AttachmentClient("viewer-test-device");
const chat = { downloadAttachment: client.download.bind(client) };
const root = createRoot(document.body.appendChild(document.createElement("main")));

export async function encryptedImage(data: number[]) {
  const sender = new AttachmentEncryptor({
    attachment_id: crypto.randomUUID(), group_id: groupId, filename: "sample.png", mime_type: "image/png",
    attachment_type: "image", plaintext_bytes: data.length, chunk_bytes: 8 * 1024 ** 2,
  });
  const wire = await sender.encryptChunk(new Uint8Array(data));
  return { descriptor: sender.descriptor(crypto.randomUUID()), wire: [...wire] };
}

export function descriptorAtSize(size: number): AttachmentDescriptor {
  const layout = new AttachmentLayout(size);
  return {
    format_version: 1, attachment_id: crypto.randomUUID(), storage_id: crypto.randomUUID(), group_id: groupId,
    filename: "long.webm", mime_type: "video/webm", attachment_type: "video", key: "07".repeat(32),
    nonce_prefix: "01".repeat(8), plaintext_bytes: size, ciphertext_bytes: layout.ciphertextBytes,
    chunk_bytes: layout.chunkBytes, chunk_count: layout.chunkCount, ciphertext_sha256: "09".repeat(32),
  };
}

export function render(descriptor: unknown) {
  root.render(descriptor === null ? null : <ReceivedMedia chat={chat} groupId={groupId} value={descriptor} autoImages={false} />);
}

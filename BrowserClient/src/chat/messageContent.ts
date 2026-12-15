import { parseAttachmentDescriptor } from "discord2-security-ts";
import type { AttachmentDescriptor } from "discord2-security-ts";

// Legacy text is unframed. A malformed reserved frame never falls back to raw text.
export const messageContentPrefix = "\u0000d2-message:";
const maxAttachments = 100;

export interface MessageContent {
  text: string;
  attachments?: readonly AttachmentDescriptor[];
}

export function validateMessageAttachments(value: unknown, groupId: string): AttachmentDescriptor[] {
  if (!Array.isArray(value) || value.length > maxAttachments) throw new Error("Invalid message attachments.");
  const descriptors = value.map((item: unknown) => parseAttachmentDescriptor(item));
  if (descriptors.some((item) => item.group_id !== groupId)
      || new Set(descriptors.map(({ attachment_id }) => attachment_id)).size !== descriptors.length
      || new Set(descriptors.map(({ storage_id }) => storage_id)).size !== descriptors.length) {
    throw new Error("Message attachments do not match the group or contain duplicates.");
  }
  return descriptors;
}

export function encodeMessageContent(groupId: string, content: MessageContent): string {
  const attachments = validateMessageAttachments(content.attachments ?? [], groupId);
  return messageContentPrefix + JSON.stringify({ version: 1, text: content.text, attachments });
}

export function decodeMessageContent(
  groupId: string, plaintext: string, attachmentIds: unknown = [],
): MessageContent {
  try {
    if (!Array.isArray(attachmentIds) || attachmentIds.some((id: unknown) => typeof id !== "string")) {
      throw new Error("Invalid archived attachment list.");
    }
    if (!plaintext.startsWith(messageContentPrefix) && !attachmentIds.length) return { text: plaintext };
    if (!plaintext.startsWith(messageContentPrefix)) throw new Error("Missing message content frame.");
    const frame: unknown = JSON.parse(plaintext.slice(messageContentPrefix.length));
    if (!frame || typeof frame !== "object" || Object.keys(frame).length !== 3
        || !("version" in frame) || frame.version !== 1 || !("text" in frame) || typeof frame.text !== "string"
        || !("attachments" in frame)) throw new Error("Invalid message content frame.");
    const attachments = validateMessageAttachments(frame.attachments, groupId);
    if (attachments.length !== attachmentIds.length
        || attachments.some((item, index) => item.storage_id !== attachmentIds[index])) {
      throw new Error("The archive attachment list does not match the authenticated message.");
    }
    return { text: frame.text, ...(attachments.length ? { attachments } : {}) };
  } catch {
    return { text: "Unsupported or invalid message content." };
  }
}

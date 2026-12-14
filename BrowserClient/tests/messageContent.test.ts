import { expect, test } from "@playwright/test";
import { conversationTimeline } from "../src/chat/conversationTimeline";
import type * as Codec from "../src/chat/messageContent";
import type { AttachmentDescriptor } from "discord2-security-ts";
import { browserBundle, serveBrowserModule, testOrigin } from "./browserFixture";

const group = "application-codec";
const codecUrl = "/message-codec.js";
const image: AttachmentDescriptor = {
  format_version: 1, group_id: group, attachment_id: "bdbc3845-2d35-44a5-b8c3-cd565f3ddf38",
  storage_id: "dfa0bee2-50a9-4019-b942-1f3427f1d3b4", filename: "test.png", mime_type: "image/png", attachment_type: "image",
  plaintext_bytes: 1, ciphertext_bytes: 53, chunk_bytes: 8 * 1024 ** 2, chunk_count: 1,
  key: "a5".repeat(32), nonce_prefix: "c4".repeat(8), ciphertext_sha256: "99".repeat(32),
};
const video: AttachmentDescriptor = {
  ...image, attachment_id: "ae9314db-fa08-4888-ba77-de77d90b25df",
  storage_id: "78de0465-4da6-4963-a1b8-4f12b258483e", filename: "test.mp4", mime_type: "video/mp4", attachment_type: "video",
};
let script: string;

test.beforeAll(async () => { script = await browserBundle("src/chat/messageContent.ts"); });

test("application codec reads legacy text, framed text, and ordered image and video descriptors", async ({ page }) => {
  await serveBrowserModule(page.context(), "/message-codec", script);
  await page.goto(testOrigin + "/message-codec");
  const legacy = ["legacy message", JSON.stringify({ version: 1, text: "plain text", attachments: [image] })];
  const framed = [{ text: "versioned text" }, { text: "", attachments: [image] }, { text: "A caption", attachments: [video, image] }];
  const decoded = await page.evaluate(async ({ codecUrl, group, legacy, framed }) => {
    const { decodeMessageContent, encodeMessageContent } = await import(codecUrl) as typeof Codec;
    return [
      ...legacy.map((text) => decodeMessageContent(group, text)),
      ...framed.map((item) => decodeMessageContent(
        group, encodeMessageContent(group, item), item.attachments?.map(({ storage_id }) => storage_id),
      )),
    ];
  }, { codecUrl, group, legacy, framed });
  expect(decoded).toEqual([...legacy.map((text) => ({ text })), ...framed]);
});

test("malformed or unrelated frames never fall back to raw text or reveal the key", async ({ page }) => {
  await serveBrowserModule(page.context(), "/message-codec", script);
  await page.goto(testOrigin + "/message-codec");
  const frame = { version: 1, text: "secret caption", attachments: [image] };
  const invalid = [
    "{", JSON.stringify({ ...frame, version: 2 }), JSON.stringify({ ...frame, unexpected: true }),
    JSON.stringify({ ...frame, attachments: [{ ...image, chunk_count: 2 }] }),
    JSON.stringify({ ...frame, attachments: [{ ...image, group_id: "other" }] }),
    JSON.stringify({ ...frame, attachments: [image, image] }),
    JSON.stringify({ ...frame, attachments: [video] }),
  ];
  const decoded = await page.evaluate(async ({ codecUrl, group, invalid, id }) => {
    const { decodeMessageContent, messageContentPrefix } = await import(codecUrl) as typeof Codec;
    return [
      ...invalid.map((value) => decodeMessageContent(group, messageContentPrefix + value, [id])),
      decodeMessageContent(group, "unframed text with links", [id]),
      decodeMessageContent(group, "malformed linkage", null),
    ];
  }, { codecUrl, group, invalid, id: image.storage_id });
  expect(decoded).toEqual(Array.from({ length: invalid.length + 2 }, () => ({ text: "Unsupported or invalid message content." })));
});

test("conversation merge retains validated attachments from history across a live duplicate", () => {
  const live = { id: "same", sender: "alice", text: "live", epoch: 2, index: 7 };
  const restored = { id: "same", group, title: "Test group", sender: "alice", text: "saved", index: 7, attachments: [image] };
  expect(conversationTimeline({ id: group, history: [live] }, [restored])).toEqual([{ ...live, attachments: [image] }]);
  expect(conversationTimeline({ id: group, history: [] }, [restored])).toMatchObject([{ attachments: [image] }]);
});

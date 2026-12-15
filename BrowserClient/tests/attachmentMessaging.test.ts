import { test, expect } from "@playwright/test";
import type { BrowserContext, Page, Route } from "@playwright/test";
import { createHash, randomUUID } from "node:crypto";
import { browserBundle, serveBrowserModule, testOrigin } from "./browserFixture";
import type { HistoryEnvelope } from "../src/chat/browserAuth";
import type * as Harness from "./attachmentChatHarness";

const moduleUrl = "/attachment-chat.js";
const group = "/api/groups/5938deee-bbb4-4dca-9295-f4c0a885b1af";
let script: string;

test.beforeAll(async () => { script = await browserBundle("tests/attachmentChatHarness.ts"); });

interface Reservation {
  reservation_id: string;
  plaintext_bytes: number;
  ciphertext_bytes: number;
  ciphertext_sha256: string;
  format_version: number;
  chunk_bytes: number;
}
interface Upload {
  id: string;
  data: Reservation;
  state: string;
  part?: Buffer;
}
interface Archived {
  group_id: string;
  message_id: string;
  transcript_index: number;
  epoch: number;
  attachment_ids?: string[];
}

class ChatApi {
  readonly reservations = new Map<string, Upload>();
  readonly packets = new Map<string, Archived>();
  readonly messageAttempts: { id: string; raw: string }[] = [];
  readonly historyEntries: Record<string, unknown>[] = [];
  private backup?: Record<string, unknown>;
  approval: { request_id: string; recipient_key: string; envelope: HistoryEnvelope } | null = null;
  private epoch = 0;
  mediaEnabled = true;
  dropReceipt = false;
  failPart = false;
  rejectPublication = false;
  holdPart?: Promise<void>;
  partStarted = false;

  async install(context: BrowserContext) {
    await serveBrowserModule(context, "/attachment-chat", script);
    await context.route(testOrigin + "/api/**", (route) => this.handle(route));
  }

  private async handle(route: Route) {
    const request = route.request();
    const { pathname } = new URL(request.url());
    const method = request.method();
    const json = (value: unknown, status = 200) => route.fulfill({ status, json: value });
    if (pathname === "/api/browser/devices") {
      return json([{ device_id: "browser-test-attachment-device", group_approved: true, revoked: false }]);
    }
    if (pathname.startsWith("/api/browser/login-history")) {
      if (method === "PUT") {
        this.approval = null;
        return route.fulfill({ status: 204 });
      }
      return json(this.approval);
    }
    if (pathname.endsWith("/backup")) {
      if (method === "PUT") this.backup = { ...request.postDataJSON(), version: 1 };
      return this.backup ? json(this.backup) : json({}, 404);
    }
    if (pathname.includes("/entries")) {
      if (method === "PUT") {
        this.historyEntries.push({ ...request.postDataJSON(), message_id: pathname.split("/").at(-1),
          sequence: this.historyEntries.length + 1 });
        return route.fulfill({ status: 204 });
      }
      return json(this.historyEntries);
    }
    if (pathname === "/api/groups") {
      return json([{ group_id: group.split("/").at(-1), participation: "enrolled", group_name: "Attachment test" }]);
    }
    if (pathname === "/api/membership-inbox" || pathname === "/api/invitations" || pathname.endsWith("/device-joins")) return json([]);
    if (pathname.startsWith(group + "/attachments")) {
      if (!this.mediaEnabled) return json({}, 503);
      if (pathname === group + "/attachments") {
        if (method === "GET") return json({
          format_version: 1, chunk_bytes: 8 * 1024 ** 2, max_plaintext_bytes: 5_000_000_000,
          max_message_plaintext_bytes: 5_000_000_000, max_per_message: 5, max_range_bytes: 32 * 1024 ** 2,
        });
        const data = request.postDataJSON() as Reservation;
        expect(Object.keys(data).sort()).toEqual([
          "chunk_bytes", "ciphertext_bytes", "ciphertext_sha256", "format_version", "plaintext_bytes", "reservation_id",
        ]);
        const item = this.reservations.get(data.reservation_id) ?? { id: randomUUID(), data, state: "pending" };
        this.reservations.set(data.reservation_id, item);
        return json(this.status(item));
      }
      const [id, action] = pathname.slice((group + "/attachments/").length).split("/");
      const item = [...this.reservations.values()].find((value) => value.id === id);
      if (!item) return json({}, 404);
      if (method === "DELETE") {
        item.state = "deleted";
        return route.fulfill({ status: 204 });
      }
      if (action === "parts") {
        this.partStarted = true;
        await this.holdPart;
        if (this.failPart) {
          this.failPart = false;
          return json({}, 503);
        }
        expect(request.headers()["content-type"]).toBe("application/octet-stream");
        const part = request.postDataBuffer();
        expect(part?.length).toBe(item.data.ciphertext_bytes);
        expect(part?.includes(Buffer.from([0, 255, 128, 4, 0]))).toBe(false);
        expect(part?.includes("private-test-image.png")).toBe(false);
        item.part = part!;
        item.state = "uploading";
        return json({ number: 1, size_bytes: part!.length });
      }
      if (action === "complete") {
        expect(createHash("sha256").update(item.part!).digest("hex")).toBe(item.data.ciphertext_sha256);
        item.state = "uploaded";
        return json(this.status(item));
      }
      if (action === "content" && item.part && item.state === "committed") {
        const range = request.headers().range;
        return route.fulfill({
          status: range ? 206 : 200, body: item.part, contentType: "application/octet-stream",
          headers: { "Content-Length": String(item.part.length),
            ...(range ? { "Content-Range": "bytes 0-" + (item.part.length - 1) + "/" + item.part.length } : {}) },
        });
      }
      return json({}, 404);
    }
    if (pathname === group && method === "PUT") return json({});
    if (pathname.startsWith(group + "/messages/") && method === "PUT") {
      const id = pathname.split("/").at(-1)!;
      const body = request.postDataJSON() as Archived;
      this.messageAttempts.push({ id, raw: request.postData()! });
      if (this.rejectPublication && body.attachment_ids?.length) {
        this.rejectPublication = false;
        return route.fulfill({ status: 409, headers: { "X-Archive-Rejection": "attachment-unavailable" }, json: {} });
      }
      let accepted = this.packets.get(id);
      if (!accepted) {
        expect(body.epoch).toBe(this.epoch);
        for (const attachmentId of body.attachment_ids ?? []) {
          const upload = [...this.reservations.values()].find(({ id }) => id === attachmentId);
          expect(upload?.state).toBe("uploaded");
          upload!.state = "committed";
        }
        accepted = { ...body, message_id: id, group_id: group.split("/").at(-1)!, transcript_index: this.packets.size + 1 };
        this.packets.set(id, accepted);
        if (this.dropReceipt && body.attachment_ids?.length) {
          this.dropReceipt = false;
          return route.abort();
        }
      }
      return json(accepted);
    }
    const epoch = /\/epochs\/(\d+)(?:\/(\w+))?$/.exec(pathname);
    if (epoch) {
      if (epoch[2] === "rotation") return json({ token: "mock-rotation-turn" });
      if (method === "PUT") {
        this.epoch = Number(epoch[1]);
        return json({});
      }
      const messages = [...this.packets.values()].filter((item) => item.epoch === Number(epoch[1]));
      return json({ active_epoch: this.epoch, accepted: messages.length, limit: 7, messages, revoked_device_ids: [] });
    }
    throw new Error("Unexpected mock API call " + method + " " + pathname);
  }

  private status(item: Upload) {
    return {
      ...item.data, attachment_id: item.id, state: item.state, part_count: 1,
      expires_at: new Date(Date.now() + 86_400_000).toISOString(),
      parts: item.part ? [{ number: 1, size_bytes: item.part.length }] : [],
    };
  }
}

async function initialize(page: Page, api: ChatApi) {
  await api.install(page.context());
  await page.goto(testOrigin + "/attachment-chat");
  await page.evaluate(async (url) => (await import(url) as typeof Harness).initialize(), moduleUrl);
}

test("two tabs send text and rotate while uploading, then reconcile a lost attachment receipt across reload", async ({ page, browser }) => {
  const api = new ChatApi();
  let release!: () => void;
  api.holdPart = new Promise<void>((resolve) => { release = resolve; });
  api.dropReceipt = true;
  await initialize(page, api);
  const upload = page.evaluate(async (url) => (await import(url) as typeof Harness).sendAttachment(), moduleUrl);
  const uploadError = upload.then(() => null, (error: unknown) => error);
  await expect.poll(() => api.partStarted).toBe(true);

  const tab = await page.context().newPage();
  await tab.goto(testOrigin + "/attachment-chat");
  await tab.evaluate(async (url) => {
    const harness = await import(url) as typeof Harness;
    for (let index = 0; index < 7; index++) await harness.sendText("text " + index);
  }, moduleUrl);
  release();
  expect(await uploadError).toBeTruthy();
  expect(api.packets.size).toBe(8);
  expect([...api.packets.values()].at(-1)?.epoch).toBe(1);
  await page.reload();
  const recovered = await page.evaluate(async (url) => {
    const harness = await import(url) as typeof Harness;
    const [draft] = await harness.pending();
    if (!draft?.ready) throw new Error("Expected a resumable draft after reloading");
    await harness.resume(draft.id);
    const download = await harness.download();
    const stored = await harness.localData();
    const restored = await harness.backUpAndRestore();
    return { download, stored, restored, pending: await harness.pending() };
  }, moduleUrl);
  expect(recovered.pending).toEqual([]);
  expect(recovered.download.output).toEqual([0, 255, 128, 4, 0]);
  expect(recovered.download.range).toEqual(recovered.download.output);
  expect(recovered.restored.at(-1)).toMatchObject({
    text: "A caption", attachments: [{ filename: "private-test-image.png", key: recovered.download.key }],
  });
  expect(recovered.stored).not.toContain(recovered.download.key);
  expect(recovered.stored).not.toContain("private-test-image.png");
  expect(JSON.stringify(api.historyEntries)).not.toContain(recovered.download.key);
  expect(JSON.stringify(api.historyEntries)).not.toContain("private-test-image.png");
  expect(api.messageAttempts.at(-1)).toEqual(api.messageAttempts.at(-2));
  expect(api.messageAttempts.at(-1)?.raw).not.toContain(recovered.download.key);
  expect(api.messageAttempts.at(-1)?.raw).not.toContain("private-test-image.png");
  expect(api.packets.size).toBe(8);

  const separate = await browser.newContext();
  try {
    await api.install(separate);
    const replacement = await separate.newPage();
    await replacement.goto(testOrigin + "/attachment-chat");
    const recipientKey = await replacement.evaluate(async (url) => (await import(url) as typeof Harness).replacementKey(), moduleUrl);
    const approved = await page.evaluate(async ({ url, recipientKey }) => {
      const harness = await import(url) as typeof Harness;
      return { request_id: harness.loginRequest, envelope: await harness.approveHistory(recipientKey) };
    }, { url: moduleUrl, recipientKey });
    if (approved.envelope === "no_backup") throw new Error("Expected a protected history envelope");
    api.approval = { ...approved, envelope: approved.envelope, recipient_key: recipientKey };
    const read = () => replacement.evaluate(async (url) => (await import(url) as typeof Harness).receiveHistory(), moduleUrl);
    expect((await read()).at(-1)).toMatchObject({ attachments: [{ key: recovered.download.key }] });
    expect(api.approval).toBeNull();
    await replacement.reload();
    expect((await read()).at(-1)).toMatchObject({ attachments: [{ filename: "private-test-image.png" }] });
  } finally {
    await separate.close();
  }
});

test("interrupted transfers resume, cancelled drafts do not send, and text works during media outages", async ({ page }) => {
  const api = new ChatApi();
  await initialize(page, api);
  api.failPart = true;
  await expect(page.evaluate(async (url) => (await import(url) as typeof Harness).sendAttachment(), moduleUrl)).rejects.toThrow();
  expect(api.packets.size).toBe(0);
  await page.reload();
  await page.evaluate(async (url) => {
    const harness = await import(url) as typeof Harness;
    const [draft] = await harness.pending();
    if (!draft?.ready) throw new Error("Expected a ready draft");
    await harness.resume(draft.id);
  }, moduleUrl);
  expect(api.reservations.size).toBe(1);
  expect(api.packets.size).toBe(1);

  await expect(page.evaluate(async (url) => (await import(url) as typeof Harness).sendAttachment(true), moduleUrl)).rejects.toThrow();
  await page.evaluate(async (url) => {
    const harness = await import(url) as typeof Harness;
    const [draft] = await harness.pending();
    if (!draft) throw new Error("Expected cancelled upload to be recoverable");
    await harness.cancel(draft.id);
  }, moduleUrl);
  expect([...api.reservations.values()].at(-1)?.state).toBe("deleted");
  expect(api.packets.size).toBe(1);
  api.mediaEnabled = false;
  await expect(page.evaluate(async (url) => (await import(url) as typeof Harness).download(), moduleUrl))
    .rejects.toThrow("temporarily unavailable");
  await page.evaluate(async (url) => (await import(url) as typeof Harness).sendText("works without media"), moduleUrl);
  expect(api.packets.size).toBe(2);
});


test("a definitive attachment publication failure preserves the sender generation for text and retry", async ({ page }) => {
  const api = new ChatApi();
  api.rejectPublication = true;
  await initialize(page, api);
  await expect(page.evaluate(async (url) => (await import(url) as typeof Harness).sendAttachment(), moduleUrl)).rejects.toThrow();
  expect(api.packets.size).toBe(0);
  const generation = () => page.evaluate(async (url) => {
    const harness = await import(url) as typeof Harness;
    const { groups } = JSON.parse(await harness.localData()) as { groups: { state: { ratchets: [number, unknown, number][] } }[] };
    return groups[0]?.state.ratchets[0]?.[2] ?? 0;
  }, moduleUrl);
  expect(await generation()).toBe(0);
  await page.evaluate(async (url) => (await import(url) as typeof Harness).sendText("sent after a rejected attachment"), moduleUrl);
  expect(await generation()).toBe(1);
  await page.evaluate(async (url) => {
    const harness = await import(url) as typeof Harness;
    const [draft] = await harness.pending();
    if (!draft) throw new Error("The failed attachment draft did not survive");
    await harness.resume(draft.id);
  }, moduleUrl);
  expect(api.packets.size).toBe(2);
  expect(await generation()).toBe(2);
  expect(api.messageAttempts.at(-1)?.id).toBe(api.messageAttempts[0]?.id);
  expect(api.reservations.size).toBe(1);
});

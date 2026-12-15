import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { browserBundle, serveBrowserModule, testOrigin } from "./browserFixture";
import type * as Media from "./mediaViewerHarness";

const moduleUrl = "/media-viewer.js";
let script: string;

test.beforeAll(async () => { script = await browserBundle("tests/mediaViewerHarness.tsx"); });
test.beforeEach(async ({ page }) => {
  await serveBrowserModule(page.context(), "/media-viewer", script);
  await page.goto(testOrigin + "/media-viewer");
});

test("validates the 5 GB boundary, combined size, file count and actual image bytes", async ({ page }) => {
  const png = await readFile(new URL("./fixtures/green.png", import.meta.url));
  const webm = await readFile(new URL("./fixtures/green.webm", import.meta.url));
  const result = await page.evaluate(async ({ moduleUrl, png, webm }) => {
    const { selectMedia, validateSelection } = await import(moduleUrl) as typeof Media;
    const limits = { max_plaintext_bytes: 5_000_000_000, max_message_plaintext_bytes: 5_000_000_000, max_per_message: 5 };
    validateSelection([{ name: "boundary.webm", size: 5_000_000_000 }], limits);
    const errors: string[] = [];
    for (const files of [
      [{ name: "oversized.webm", size: 5_000_000_001 }],
      [{ name: "one.webm", size: 5_000_000_000 }, { name: "two.png", size: 1 }],
      Array.from({ length: 6 }, (_, index) => ({ name: String(index), size: 1 })),
    ]) {
      try { validateSelection(files, limits); } catch (error) { errors.push(String(error)); }
    }
    for (const file of [
      new File(["<svg xmlns='http://www.w3.org/2000/svg'/>"], "faked.png", { type: "image/png" }),
      new File([new Uint8Array(png)], "mismatched.webp", { type: "image/webp" }),
    ]) {
      try { await selectMedia(file); } catch (error) { errors.push(String(error)); }
    }
    const image = await selectMedia(new File([new Uint8Array(png)], "pasted.png"));
    const video = await selectMedia(new File([new Uint8Array(webm)], "clip.webm", { type: "video/webm" }));
    return { errors, image: [image.type, image.file.type, image.preview], video: [video.type, video.preview] };
  }, { moduleUrl, png: [...png], webm: [...webm] });
  expect(result.errors).toEqual([
    expect.stringContaining("per-file limit"), expect.stringContaining("combined limit"),
    expect.stringContaining("at most 5"), expect.stringContaining("not a supported"), expect.stringContaining("not a supported"),
  ]);
  expect(result.image).toEqual(["image/png", "image/png", true]);
  expect(result.video).toEqual(["video/webm", false]);
});

test("large downloads commit only after verification, write sequential chunks and abort on cancellation or failure", async ({ page }) => {
  const sample = await readFile(new URL("./fixtures/green.webm", import.meta.url));
  const result = await page.evaluate(async ({ moduleUrl, sample }) => {
    const { saveMediaFile, readMediaBlob } = await import(moduleUrl) as typeof Media;
    const MiB = 1024 ** 2;
    const chunk = new Uint8Array(5 * MiB);
    chunk.set(sample);
    const size = chunk.length * 8;
    const results = [];
    for (const how of ["ok", "cancel", "integrity"]) {
      const controller = new AbortController();
      let bytes = 0;
      let largest = 0;
      let committed = false;
      let aborted = false;
      let errored = false;
      const handle = {
        async createWritable() {
          return {
            async write(bytesToWrite: Uint8Array) {
              await new Promise<void>((resolve) => window.setTimeout(resolve, 0));
              bytes += bytesToWrite.length;
              largest = Math.max(largest, bytesToWrite.length);
            },
            async close() { committed = true; },
            async abort() { aborted = true; },
          };
        },
      } as unknown as FileSystemFileHandle;
      try {
        await saveMediaFile(handle, async (write) => {
          for (let index = 0; index < 8; index++) await write(chunk);
          if (how === "integrity") throw new Error("Ciphertext digest mismatch");
        }, "video/webm", size, (written) => {
          if (written !== bytes) throw new Error("Writer backpressure was lost");
          if (how === "cancel") controller.abort();
        }, controller.signal);
      } catch { errored = true; }
      results.push({ bytes, largest, committed, aborted, errored });
    }
    let blobRejected = false;
    let readStarted = false;
    try {
      await readMediaBlob(async () => { readStarted = true; }, "video/webm", size, () => {}, new AbortController().signal);
    } catch { blobRejected = true; }
    return { results, size, chunk: chunk.length, blobRejected, readStarted };
  }, { moduleUrl, sample: [...sample] });
  expect(result).toMatchObject({
    results: [
      { bytes: result.size, largest: result.chunk, committed: true, aborted: false, errored: false },
      { bytes: result.chunk, largest: result.chunk, committed: false, aborted: true, errored: true },
      { bytes: result.size, largest: result.chunk, committed: false, aborted: true, errored: true },
    ],
    blobRejected: true, readStarted: false,
  });
});

test("shows integrity and authorization errors and revokes authenticated image previews", async ({ page }) => {
  const sample = await readFile(new URL("./fixtures/green.png", import.meta.url));
  const protectedImage = await page.evaluate(async ({ moduleUrl, sample }) =>
    (await import(moduleUrl) as typeof Media).encryptedImage(sample), { moduleUrl, sample: [...sample] });
  await page.evaluate(() => {
    const original = URL.revokeObjectURL.bind(URL);
    document.body.dataset.revoked = "0";
    URL.revokeObjectURL = (url) => {
      document.body.dataset.revoked = String(Number(document.body.dataset.revoked) + 1);
      original(url);
    };
  });
  let state: "corrupt" | "denied" | "missing" | "available" = "corrupt";
  let requests = 0;
  await page.route("**/attachments/*/content", (route) => {
    requests++;
    if (state === "denied" || state === "missing") return route.fulfill({ status: state === "denied" ? 403 : 404 });
    const bytes = Buffer.from(protectedImage.wire);
    if (state === "corrupt") bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 1;
    return route.fulfill({ status: 200, body: bytes, headers: { "Content-Length": String(bytes.length) } });
  });
  const render = (descriptor: unknown) => page.evaluate(async ({ moduleUrl, descriptor }) =>
    (await import(moduleUrl) as typeof Media).render(descriptor), { moduleUrl, descriptor });
  await render({ ...protectedImage.descriptor, mime_type: "image/svg+xml" });
  await expect(page.getByText("Unsupported attachment format.")).toBeVisible();
  expect(requests).toBe(0);
  await render(protectedImage.descriptor);
  expect(requests).toBe(0);
  const view = page.getByRole("button", { name: "View full image" });
  await view.click();
  await expect(page.getByRole("alert")).toContainText(/authentication|corrupt|decrypt/i);
  await expect(page.getByRole("img")).toHaveCount(0);
  state = "denied";
  await view.click();
  await expect(page.getByRole("alert")).toHaveText("The attachment transfer could not be completed.");
  state = "missing";
  await view.click();
  await expect(page.getByRole("alert")).toHaveText("The attachment is unavailable.");
  state = "available";
  await view.click();
  await expect(page.getByRole("dialog", { name: "sample.png" }).getByRole("img")).toBeVisible();
  expect(await page.locator("body").innerHTML()).not.toContain(protectedImage.descriptor.key);
  await render(null);
  await expect(page.locator("body")).toHaveAttribute("data-revoked", "1");
});

test("a maximum-size video offers save-to-file without requesting or creating a preview", async ({ page }) => {
  await page.evaluate(async (moduleUrl) => {
    const { render, descriptorAtSize } = await import(moduleUrl) as typeof Media;
    Object.defineProperty(window, "showSaveFilePicker", { value: async () => {}, configurable: true });
    render(descriptorAtSize(5_000_000_000));
  }, moduleUrl);
  await expect(page.getByRole("button", { name: "Save to file" })).toBeEnabled();
  await expect(page.getByText("5 GB", { exact: false })).toBeVisible();
  await expect(page.getByText("too large for in-chat playback", { exact: false })).toBeVisible();
  await expect(page.locator("video")).toHaveCount(0);
});

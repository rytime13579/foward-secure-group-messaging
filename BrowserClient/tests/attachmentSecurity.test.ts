import { test, expect } from "@playwright/test";
import { fileURLToPath } from "node:url";
import { build } from "vite";

test("SecurityTS browser bundle encrypts and decrypts attachments with Web Crypto", async ({ page }) => {
  const root = fileURLToPath(new URL("../../SecurityTS", import.meta.url));
  const result = await build({
    root, configFile: false, logLevel: "error",
    build: { target: "es2022", write: false, lib: { entry: "tests/browserSmoke.ts", formats: ["es"] } },
  });
  const bundle = Array.isArray(result) ? result[0] : result;
  if (!bundle || !("output" in bundle)) throw new Error("Expected a browser bundle");
  const script = bundle.output.find((item) => item.type === "chunk" && item.isEntry);
  if (!script || script.type !== "chunk") throw new Error("Expected the browser smoke entry point");

  await page.route("http://localhost/attachment-smoke.js", (route) =>
    route.fulfill({ contentType: "application/javascript", body: script.code }));
  await page.route("http://localhost/attachment-smoke", (route) =>
    route.fulfill({ contentType: "text/html", body: "<!doctype html><title>Attachment security smoke test</title>" }));
  await page.goto("http://localhost/attachment-smoke");
  const succeeded = await page.evaluate(async () => {
    const url = "/attachment-smoke.js";
    const { runBrowserSmoke } = await import(url) as { runBrowserSmoke: () => Promise<void> };
    await runBrowserSmoke();
    return globalThis.isSecureContext;
  });
  expect(succeeded).toBe(true);
});

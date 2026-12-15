import { test, expect } from "@playwright/test";
import { browserBundle, serveBrowserModule, testOrigin } from "./browserFixture";

test("SecurityTS browser bundle encrypts and decrypts attachments with Web Crypto", async ({ page }) => {
  const script = await browserBundle("tests/browserSmoke.ts", new URL("../../SecurityTS", import.meta.url));
  await serveBrowserModule(page.context(), "/attachment-smoke", script);
  await page.goto(testOrigin + "/attachment-smoke");
  const succeeded = await page.evaluate(async () => {
    const url = "/attachment-smoke.js";
    const { runBrowserSmoke } = await import(url) as { runBrowserSmoke: () => Promise<void> };
    await runBrowserSmoke();
    return globalThis.isSecureContext;
  });
  expect(succeeded).toBe(true);
});

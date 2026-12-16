import { test, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";
import type * as Layout from "./voiceLayoutHarness";
import type * as Lifecycle from "./voiceLifecycleHarness";
import { browserBundle, serveBrowserModule, testOrigin } from "./browserFixture";
import { incoming, observeVoice, released, resources } from "./voiceBrowser";
import type * as Voice from "./voiceHarness";

const moduleUrl = "/voice-checks.js";
let script: string;

test.beforeAll(async () => { script = await browserBundle("tests/voiceHarness.ts"); });
test.beforeEach(async ({ page }) => {
  await serveBrowserModule(page.context(), "/voice-checks", script);
  await page.goto(testOrigin + "/voice-checks");
});

test("device signatures bind timestamps, generation pairs, exact payloads and a mesh-wide sequence", async ({ page }) => {
  expect(await page.evaluate(async (url) => (await import(url) as typeof Voice).signatures(), moduleUrl))
    .toEqual({ accepted: true, sequences: [1, 2, 3], duplicate: false, extra: false, invalid: 0 });
});

test("the browser rejects non-audio SDP, invalid ICE, mismatched fragments and relay leaks", async ({ page }) => {
  expect(await page.evaluate(async (url) => (await import(url) as typeof Voice).profile(), moduleUrl))
    .toEqual({ offer: true, answer: true, host: true, relay: true, malformed: 0, ice: 0,
      direct: false, mismatch: false, badMid: false });
});

test("only matching signed leaves, approved account bindings and current devices can exchange media", async ({ page }) => {
  expect(await page.evaluate(async (url) => (await import(url) as typeof Voice).trust(), moduleUrl))
    .toEqual({ verified: 2, removed: 1, changed: true, swapped: true, impostor: true,
      duplicate: true, missingSelf: true, revoked: true });
});

test("synchronization and ICE queues expire and enforce count, byte, rate and relay policy limits", async ({ page }) => {
  expect(await page.evaluate(async (url) => (await import(url) as typeof Voice).bounds(), moduleUrl))
    .toEqual({ count: true, fifo: true, size: true, cleared: true, expired: true, quota: true,
      relay: "relay", noFallback: true, noStun: true });
});

test("untrusted, replayed and wrong-negotiation descriptions and candidates never reach native WebRTC", async ({ page }) => {
  expect(await page.evaluate(async (url) => (await import(url) as typeof Voice).peerBoundary(), moduleUrl))
    .toEqual({ invalidAccepted: 0, descriptions: 1, candidates: 1, answered: true, last: 4 });
});

test("large voice rosters scroll separately from messages and keep the composer usable", async ({ page }, info) => {
  const layout = await browserBundle("tests/voiceLayoutHarness.tsx");
  await serveBrowserModule(page.context(), "/voice-layout", layout);
  await page.goto(testOrigin + "/voice-layout");
  await page.addStyleTag({ content: await readFile(new URL("../src/styles.css", import.meta.url), "utf8") });
  for (const count of [20, 64]) {
    await page.evaluate(async (size) => {
      const module = "/voice-layout.js";
      (await import(module) as typeof Layout).render(size);
    }, count);
    const tiles = page.locator(".voice-person");
    await expect(tiles).toHaveCount(count);
    const buttons = page.getByRole("button", { name: "Join call", exact: true });
    await expect(buttons).toHaveCount(2);
    for (const join of await buttons.all()) {
      await expect(join).toBeEnabled({ enabled: count < 64 });
    }
    await expect(page.locator(".voice-heading time")).toHaveText(/^06:2\d$/);
    for (const [width, height] of [[1440, 900], [1280, 720], [960, 680], [768, 720], [390, 740], [320, 640]] as const) {
      await page.setViewportSize({ width, height });
      const dimensions = await page.evaluate(() => {
        const thread = document.querySelector(".thread")!;
        const people = document.querySelector(".voice-people")!;
        const panel = document.querySelector(".voice-panel")!;
        const composer = document.querySelector(".composer")!;
        const before = panel.getBoundingClientRect().top;
        people.scrollTop = people.scrollHeight;
        thread.scrollTop = thread.scrollHeight;
        return { width: document.documentElement.scrollWidth, thread: thread.clientHeight,
          listOverflow: people.scrollWidth - people.clientWidth, scrolling: people.scrollTop > 0 && thread.scrollTop > 0,
          fixed: panel.getBoundingClientRect().top === before,
          composerBelow: composer.getBoundingClientRect().top > panel.getBoundingClientRect().bottom,
          accessible: people.lastElementChild!.getBoundingClientRect().bottom <= panel.getBoundingClientRect().bottom + 1 };
      });
      if (count === 20) await page.screenshot({ path: info.outputPath("layout-" + width + ".png"), fullPage: width < 760 });
      expect(dimensions, String(width)).toMatchObject({ width, listOverflow: 0, scrolling: true,
        fixed: true, composerBelow: true, accessible: true });
      expect(dimensions.thread).toBeGreaterThan(100);
    }
  }
});

test("Strict Mode replays effects without duplicate ringing, unbounded cards or retained ownership", async ({ page }) => {
  const lifecycle = await browserBundle("tests/voiceLifecycleHarness.tsx", undefined, "development");
  const path = "/voice-lifecycle.js";
  await serveBrowserModule(page.context(), "/voice-lifecycle", lifecycle);
  await page.addInitScript(observeVoice);
  const account = { account_id: "00000000-0000-4000-8000-000000000001", username: "observer", online: true };
  await page.route("**/api/groups/*/roster?voice=true", (route) => route.fulfill({ json: {
    epoch: 0, accounts: [account], members: [{ ...account, device_id: "browser-observer",
      signing_public_key_b64: Buffer.alloc(32).toString("base64") }],
  } }));
  let reads = 0;
  let unavailable = false;
  await page.route("**/api/groups/*/calls/active", (route) => {
    const group_id = new URL(route.request().url()).pathname.split("/")[3]!;
    reads++;
    if (unavailable) return route.fulfill({ status: 503 });
    return route.fulfill({ json: { call_limit: 1, calls: [{
      call_id: "00000000-0000-4000-8000-00000000001" + group_id.slice(-1),
      group_id, slot: 1, created_at: new Date().toISOString(), dismissed: false, participation: null,
      status: "active", participant_count: 1, participant_limit: 20, creator_device_id: null,
    }] } });
  });
  await page.setViewportSize({ width: 320, height: 700 });
  await page.goto(testOrigin + "/voice-lifecycle");
  await page.addStyleTag({ content: await readFile(new URL("../src/styles.css", import.meta.url), "utf8") });
  await page.evaluate(async (url) => { await import(url); }, path);
  await expect(incoming(page)).toHaveCount(8);
  await expect.poll(() => reads).toBe(10);
  expect(await page.evaluate(async (url) => (await import(url) as typeof Lifecycle).counts(), path))
    .toEqual({ mounts: 2, cleanups: 1 });
  expect(await page.locator(".voice-notifications").evaluate((list) => list.scrollWidth <= list.clientWidth)).toBe(true);
  await expect(incoming(page).first()).not.toContainText("@");
  await page.evaluate(async (url) => (await import(url) as typeof Lifecycle).repeatStart(), path);
  await expect.poll(() => reads).toBe(11);
  await expect(incoming(page)).toHaveCount(8);
  expect(await resources(page)).toEqual({ contexts: 1, mics: 0, peers: 0, players: 0 });
  expect(await page.evaluate(() => window.voiceProbe.contexts.length)).toBe(1);
  expect(await page.evaluate(() => window.voiceProbe.attempts)).toBe(0);
  unavailable = true;
  await page.evaluate(async (url) => (await import(url) as typeof Lifecycle).heartbeat(), path);
  await expect(incoming(page)).toHaveCount(0, { timeout: 7000 });
  await released(page);
  unavailable = false;
  await page.evaluate(async (url) => (await import(url) as typeof Lifecycle).heartbeat(), path);
  await expect(incoming(page)).toHaveCount(8);
  expect(await resources(page)).toEqual({ contexts: 1, mics: 0, peers: 0, players: 0 });
  await page.evaluate(async (url) => (await import(url) as typeof Lifecycle).unmount(), path);
  await released(page);
  await expect.poll(() => page.evaluate(async () => (await navigator.locks.query()).held?.length)).toBe(0);
});

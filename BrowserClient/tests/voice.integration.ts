import { readFile } from "node:fs/promises";
import { expect } from "@playwright/test";
import { activeGroupId, browserIdentity, createGroup, hold, joinPair, openGroup, openPage, send, sync, writeHeaders } from "./authHelpers";
import { addMember, audioStats, button, connected, dropSocket, header, incoming, panel, released, resources, start, test } from "./voiceBrowser";

test("group audio across three browsers, navigation, mute, attachments and hostless departure", async ({ user }, info) => {
  test.setTimeout(100_000);
  const alice = await user("mina");
  const bob = await user("theo");
  const carol = await user("rhea");
  const name = "Studio team";
  await joinPair(alice, bob, name);
  await addMember(alice, carol);
  const id = await activeGroupId(alice);
  await send(alice, "Ready to review the sketches?");
  await expect(bob.getByText("Ready to review the sketches?")).toBeVisible();
  await openPage(bob, "Friends");
  await openPage(carol, "Settings");
  await expect(header(alice).getByRole("button")).toHaveText(["Call", "Sync chat"]);
  await start(alice);
  for (const page of [bob, carol]) {
    await expect(incoming(page)).toHaveCount(1);
    await expect(incoming(page)).toContainText(name);
    await expect(incoming(page)).toContainText("@mina");
    await expect.poll(() => page.evaluate(() => window.voiceProbe.tones)).toBeGreaterThan(0);
    expect(await page.evaluate(() => window.voiceProbe.attempts)).toBe(0);
  }
  await bob.screenshot({ path: info.outputPath("incoming.png"), animations: "disabled" });
  await button(carol, "Decline").click();
  await released(carol);
  await expect(incoming(carol)).toHaveCount(0);
  await button(bob, "Accept").click();
  await expect(bob.getByRole("heading", { level: 1 })).toHaveText(name);
  await Promise.all([connected(alice), connected(bob)]);
  await expect(panel(bob)).toContainText("2 connected");
  await expect(panel(bob).getByText("Speaking", { exact: true })).toHaveCount(2);
  await button(alice, "Mute").click();
  await expect(panel(alice)).toContainText("Muted");
  await expect(panel(bob).getByText("Speaking", { exact: true })).toHaveCount(1);
  expect(await alice.evaluate(() => window.voiceProbe.microphones[0]?.enabled)).toBe(false);
  const before = (await audioStats(bob))[0]!.energy;
  await expect.poll(async () => (await audioStats(bob))[0]!.incoming).toBeGreaterThan((await audioStats(bob))[0]!.incoming + 20);
  expect((await audioStats(bob))[0]!.energy - before).toBeLessThan(0.0001);
  await button(alice, "Unmute").click();
  await expect(panel(bob).getByText("Speaking", { exact: true })).toHaveCount(2);
  await openGroup(carol, name);
  await expect(incoming(carol)).toHaveCount(0);
  await header(carol).getByRole("button", { name: "Join call" }).click();
  await Promise.all([connected(alice, 2), connected(bob, 2), connected(carol, 2)]);
  await expect(panel(alice)).toContainText("3 connected");
  await expect(panel(alice).getByText("Speaking", { exact: true })).toHaveCount(3);
  await expect(panel(alice)).toContainText("@mina (you)");
  await expect(panel(alice).locator("time")).not.toHaveText("00:00");
  for (const page of [alice, bob, carol]) {
    const sequences = await page.evaluate(() => window.voiceProbe.sequences);
    expect(sequences.length).toBeGreaterThan(3);
    expect(sequences.every((n, i) => n === i + 1)).toBe(true);
  }
  await send(bob, "I’m sharing the first draft now.");
  await expect(alice.getByText("I’m sharing the first draft now.")).toBeVisible();
  await alice.screenshot({ path: info.outputPath("active.png"), animations: "disabled" });
  for (const destination of ["Friends", "Settings", "Inbox"] as const) {
    await openPage(bob, destination);
    await expect(bob.getByRole("region", { name: "Current call" })).toContainText(name);
    expect(await resources(bob)).toEqual({ mics: 1, peers: 2, players: 2, contexts: 1 });
  }
  await bob.getByRole("button", { name: /Return to call/ }).click();
  const image = await readFile(new URL("./fixtures/green.png", import.meta.url));
  await bob.getByLabel("Attachment files").setInputFiles({ name: "sketch.png", mimeType: "image/png", buffer: image });
  await expect(bob.getByRole("img", { name: "Preview of sketch.png" })).toBeVisible();
  await button(bob, "Send").click();
  await expect(alice.getByRole("img", { name: "sketch.png", exact: true })).toBeVisible({ timeout: 10_000 });
  await connected(bob, 2);
  await button(alice, "Leave call").click();
  await released(alice);
  await expect(panel(bob)).toContainText("2 connected");
  await connected(carol);
  await button(bob, "Leave call").click();
  await released(bob);
  await expect(panel(carol)).toContainText("1 participant");
  await openPage(carol, "Inbox");
  await button(carol, "Leave call").click();
  await released(carol);
  await expect(panel(alice)).toHaveCount(0);
  expect((await (await alice.request.get("/api/groups/" + id + "/calls/active")).json()).calls).toEqual([]);
});

test("relay only selects two real coturn allocations, renews credentials and restarts ICE", async ({ user }) => {
  test.setTimeout(110_000);
  const first = await user("jules");
  const second = await user("sam");
  const name = "Relay lab";
  await joinPair(first, second, name);
  let issued = 0;
  for (const page of [first, second]) {
    await openPage(page, "Settings");
    await page.getByLabel("Relay only").check();
    await page.reload();
    await openPage(page, "Settings");
    await expect(page.getByLabel("Relay only")).toBeChecked();
    await openGroup(page, name);
    page.on("response", (response) => {
      if (response.url().endsWith("/turn-credentials?relay_only=true") && response.status() === 200) issued++;
    });
  }
  await start(first);
  await button(second, "Accept").click();
  await Promise.all([connected(first, 1, true), connected(second, 1, true)]);
  expect(issued).toBe(2);
  await expect.poll(() => issued, { timeout: 53_000, intervals: [500, 1000] }).toBeGreaterThanOrEqual(4);
  for (const page of [first, second]) {
    await expect.poll(() => page.evaluate(() => window.voiceProbe.configurations)).toBeGreaterThan(0);
    await expect.poll(() => page.evaluate(() => window.voiceProbe.restarts)).toBeGreaterThan(0);
    expect(await page.evaluate(() => window.voiceProbe.directCandidates)).toBe(0);
  }
  const before = (await audioStats(first))[0]!.energy;
  await expect.poll(async () => (await audioStats(first))[0]!.energy, { timeout: 12_000 }).toBeGreaterThan(before + 0.04);
  await Promise.all([connected(first, 1, true), connected(second, 1, true)]);
  for (const page of [first, second]) {
    await button(page, "Leave call").click();
    await released(page);
  }
});

test("voice recovers socket generations and renewals, survives an equal-member rotation, then enforces removal", async ({ user }) => {
  test.setTimeout(100_000);
  const first = await user("cora");
  const second = await user("harper");
  const name = "Rehearsal";
  await joinPair(first, second, name);
  await createGroup(second, "Other group");
  await expect(second.getByRole("heading", { level: 1 })).toHaveText("Other group");
  await start(first);
  await expect(incoming(second)).toHaveCount(1);
  await dropSocket(second);
  await expect.poll(() => second.evaluate(() => window.voiceProbe.sockets.length)).toBeGreaterThan(1);
  await expect(incoming(second)).toHaveCount(1);
  await expect.poll(() => second.evaluate(() => window.voiceProbe.tones), { timeout: 7000 }).toBeGreaterThan(1);
  expect(await resources(second)).toEqual({ contexts: 1, mics: 0, peers: 0, players: 0 });
  await button(second, "Accept").click();
  await Promise.all([connected(first), connected(second)]);
  await openGroup(second, "Other group");
  await expect(second.getByRole("region", { name: "Current call" })).toContainText(name);
  await expect(button(second, "Call")).toBeDisabled();
  await send(second, "Other group works");
  await expect(second.getByText("Other group works")).toBeVisible();
  await openGroup(second, name);
  for (let n = 1; n <= 7; n++) {
    await send(first, "Line " + n);
    await expect(second.getByText("Line " + n, { exact: true })).toBeVisible();
  }
  for (const page of [first, second]) {
    await expect(page.getByText("Epoch 2", { exact: true })).toBeVisible({ timeout: 12_000 });
    expect(await page.evaluate(() => window.voiceProbe.pcs.length)).toBe(1);
    await connected(page);
  }
  await button(second, "Mute").click();
  await dropSocket(second);
  await expect.poll(() => second.evaluate(() => window.voiceProbe.pcs.length), { timeout: 12_000 }).toBe(2);
  await expect(button(second, "Unmute")).toBeVisible();
  expect(await second.evaluate(() => window.voiceProbe.microphones[0]?.enabled)).toBe(false);
  await button(second, "Unmute").click();
  await Promise.all([connected(first), connected(second)]);
  for (const page of [first, second]) {
    expect(await page.evaluate(() => window.voiceProbe.pcs[0]?.signalingState)).toBe("closed");
    expect(await page.evaluate(() => window.voiceProbe.attempts)).toBe(1);
  }
  await openPage(first, "Settings");
  await button(first, "Renew session").click();
  await expect.poll(() => first.evaluate(() => window.voiceProbe.pcs.length), { timeout: 12_000 }).toBe(3);
  await Promise.all([connected(first), connected(second)]);
  await openGroup(first, name);
  await button(first, "Remove member").click();
  await released(second);
  await expect.poll(() => resources(first)).toMatchObject({ peers: 0, players: 0, mics: 1 });
  await expect(panel(first)).toContainText("1 participant");
  await expect(button(second, "Call")).toBeDisabled();
  await openPage(first, "Settings");
  await button(first, "Sign out").click();
  await released(first);
});

test("failed capture and unavailable relay fail closed, repeated actions, hardware loss and tab ownership clean up", async ({ user }) => {
  test.setTimeout(80_000);
  const first = await user("brook");
  await createGroup(first, "Call tests");
  await expect(button(first, "Call")).toBeEnabled();
  const group = "/api/groups/" + await activeGroupId(first) + "/calls";
  const calls = async () => (await (await first.request.get(group + "/active")).json()).calls.length;
  let starts = 0;
  first.on("request", (req) => { if (req.url().includes(group + "?slot=")) starts++; });
  await first.evaluate(() => { window.voiceProbe.denyCapture = true; });
  await button(first, "Call").click();
  await expect(first.getByRole("alert")).toContainText("Allow microphone access");
  await released(first);
  expect(starts).toBe(0);
  await first.evaluate(() => { window.voiceProbe.denyCapture = false; });
  await openPage(first, "Settings");
  await first.getByLabel("Relay only").check();
  await openGroup(first, "Call tests");
  await first.route("**/turn-credentials?relay_only=true", (route) => route.fulfill({ status: 503 }), { times: 1 });
  await button(first, "Call").click();
  await expect(first.getByRole("alert")).toContainText("Voice service unavailable");
  await released(first);
  await expect.poll(calls).toBe(0);
  expect(await first.evaluate(() => window.voiceProbe.pcs.length)).toBe(0);
  const other = await first.context().newPage();
  await other.goto("/");
  await expect(button(other, "Call")).toBeDisabled();
  await expect(button(other, "Call")).toHaveAttribute("title", /another tab/);
  await expect.poll(() => other.evaluate(() => window.voiceProbe.sockets
    .filter((socket) => socket.readyState === WebSocket.OPEN).map((socket) => socket.protocol))).toEqual([""]);
  for (let i = 0; i < 3; i++) {
    await expect(button(first, "Call")).toBeEnabled();
    await button(first, "Call").evaluate((node: HTMLButtonElement) => { node.click(); node.click(); });
    await expect(button(first, "In call")).toBeVisible();
    await expect.poll(calls).toBe(1);
    await sync(other);
    await expect(button(other, "Call")).toBeDisabled();
    expect(await first.evaluate(() => window.voiceProbe.sockets
      .filter((socket) => socket.readyState === WebSocket.OPEN).map((socket) => socket.protocol))).toEqual(["voice.v1"]);
    expect(await other.evaluate(() => window.voiceProbe.attempts)).toBe(0);
    expect(starts).toBe(i + 2);
    if (i === 2) {
      await first.evaluate(() => {
        const mic = window.voiceProbe.microphones.at(-1)!;
        mic.stop();
        mic.dispatchEvent(new Event("ended"));
      });
      await expect(first.getByRole("alert")).toContainText("Microphone disconnected");
    } else await button(first, "Leave call").click();
    await released(first);
    await expect.poll(calls).toBe(0);
    await expect(panel(first)).toHaveCount(0);
  }
  await first.close();
  await expect(button(other, "Call")).toBeEnabled({ timeout: 12_000 });
  expect(await other.evaluate(() => window.voiceProbe.sockets
    .filter((socket) => socket.readyState === WebSocket.OPEN).map((socket) => socket.protocol))).toEqual(["voice.v1"]);
  await start(other);
  await button(other, "Leave call").click();
  await released(other);
});

test("blocked remote playback has an explicit recovery path and revoked sessions stop live audio", async ({ user }) => {
  test.setTimeout(60_000);
  const first = await user("ariel");
  const second = await user("finn");
  await joinPair(first, second, "Playback");
  await second.evaluate(() => { window.voiceProbe.blockPlayback = true; });
  await start(first);
  await openPage(second, "Inbox");
  await button(second, "Accept").click();
  await expect(button(second, "Enable audio")).toBeVisible({ timeout: 10_000 });
  await expect(panel(second)).toContainText("Audio paused");
  await second.evaluate(() => { window.voiceProbe.blockPlayback = false; });
  await button(second, "Enable audio").click();
  await expect(panel(second)).toContainText("2 connected");
  await connected(second);
  const response = await second.request.post("/api/browser/signout", { headers: writeHeaders(second) });
  expect(response.ok()).toBe(true);
  await expect(button(second, "Sign in")).toBeEnabled({ timeout: 20_000 });
  await released(second);
  await expect.poll(() => resources(first)).toMatchObject({ peers: 0, players: 0 });
  await button(first, "Leave call").click();
  await released(first);
});

test("two active slots share one ringtone, identify the right creator and allow explicit selection", async ({ user }) => {
  test.setTimeout(70_000);
  const first = await user("niko");
  const second = await user("mira");
  const third = await user("liam");
  const room = "Two teams";
  await joinPair(first, second, room);
  await addMember(first, third);
  await third.evaluate(() => { window.voiceProbe.blockRingtone = true; });
  await openPage(third, "Inbox");
  await start(first);
  await expect(incoming(third)).toContainText("@niko");
  await expect(button(third, "Enable call sounds")).toBeVisible();
  expect(await third.evaluate(() => window.voiceProbe.tones)).toBe(0);
  await third.evaluate(() => { window.voiceProbe.blockRingtone = false; });
  await button(third, "Enable call sounds").click();
  await expect.poll(() => third.evaluate(() => window.voiceProbe.tones)).toBe(1);
  await button(second, "Decline").click();
  await button(second, "Start another call").click();
  await expect(button(second, "In call")).toBeVisible();
  await expect(incoming(third)).toHaveCount(2);
  await expect(incoming(third).filter({ hasText: "Call 2" })).toContainText("@mira");
  await button(first, "Decline").click();
  await expect.poll(() => third.evaluate(() => window.voiceProbe.tones), { timeout: 6000 }).toBeGreaterThan(1);
  expect(await third.evaluate(() => window.voiceProbe.contexts.length)).toBe(1);
  expect(await third.evaluate(() => window.voiceProbe.attempts)).toBe(0);
  await incoming(third).filter({ hasText: "@niko" }).getByRole("button", { name: "Decline" }).click();
  await expect(incoming(third)).toHaveCount(1);
  expect(await resources(third)).toMatchObject({ contexts: 1 });
  await button(second, "Leave call").click();
  await expect(incoming(third)).toHaveCount(0);
  await released(third);
  await openGroup(third, room);
  await expect(panel(third)).toContainText("@niko");
  await expect(panel(third)).not.toContainText("@mira");
  await button(second, "Start another call").click();
  await expect(button(second, "In call")).toBeVisible();
  await button(third, "Decline").click();
  await panel(third).getByRole("button", { name: /Call 2/ }).click();
  await expect(panel(third)).toContainText("@mira");
  await header(third).getByRole("button", { name: "Join call" }).click();
  await Promise.all([connected(second), connected(third)]);
  await button(first, "Decline").click();
  await button(first, "Leave call").click();
  await expect(panel(third)).toContainText("2 connected");
  await connected(third);
  await button(second, "Leave call").click();
  await button(third, "Leave call").click();
  for (const page of [first, second, third]) await released(page);
});

test("lost start responses, Retry-After, admission conflicts and identity changes release the microphone and lease", async ({ user }) => {
  test.setTimeout(65_000);
  const first = await user("willow");
  await createGroup(first, "Grace period");
  await expect(button(first, "Call")).toBeEnabled();
  const path = "/api/groups/" + await activeGroupId(first);
  const startPath = "**" + path + "/calls?slot=*";
  const calls = async () => (await (await first.request.get(path + "/calls/active")).json()).calls.length;
  await first.route(startPath, (route) => route.fulfill({ status: 429, headers: { "Retry-After": "2" } }), { times: 1 });
  await button(first, "Call").click();
  await expect(first.getByRole("alert")).toContainText("Try again in 2 seconds");
  await expect(button(first, "Call")).toBeDisabled();
  await released(first);
  await expect(button(first, "Call")).toBeEnabled();
  await first.route(startPath, (route) => route.fulfill({ status: 409 }), { times: 1 });
  await button(first, "Call").click();
  await expect(first.getByRole("alert")).toContainText("already in a call");
  await released(first);
  await first.route(startPath, async (route) => {
    expect((await route.fetch()).status()).toBe(200);
    await route.abort("failed");
  }, { times: 1 });
  await button(first, "Call").click();
  await expect(first.getByRole("alert")).toContainText("Could not reach the voice service");
  await released(first);
  await expect.poll(calls).toBe(0);
  await expect(panel(first)).toHaveCount(0);
  await start(first);
  await first.route("**" + path + "/roster?voice=true", async (route) => {
    const result = await route.fetch();
    const json = await result.json();
    json.members[0].signing_public_key_b64 = Buffer.alloc(32).toString("base64");
    await route.fulfill({ response: result, json });
  });
  await first.evaluate(() => window.dispatchEvent(new Event("online")));
  await expect(first.getByRole("alert")).toContainText("Could not verify");
  await released(first);
  await expect.poll(calls).toBe(0);
});

test("simultaneous signed ICE restarts resolve glare and leaving during rebind releases the rotated generation", async ({ user }) => {
  test.setTimeout(75_000);
  const first = await user("robin");
  const second = await user("jade");
  await joinPair(first, second, "Two offers");
  await start(first);
  await button(second, "Accept").click();
  const pages = [first, second];
  await Promise.all(pages.map((page) => connected(page)));
  // Hold both real offers until both peers are in have-local-offer.
  const previous = await Promise.all(pages.map((page) => page.evaluate(() => {
    const p = window.voiceProbe;
    p.holdSignals = true;
    window.dispatchEvent(new Event("online"));
    return p.descriptions;
  })));
  for (const page of pages) {
    await expect.poll(() => page.evaluate(() => window.voiceProbe.pcs[0]?.signalingState)).toBe("have-local-offer");
    await expect.poll(() => page.evaluate(() => Boolean(window.voiceProbe.flushSignals))).toBe(true);
  }
  await Promise.all(pages.map((page) => page.evaluate(() => window.voiceProbe.flushSignals?.())));
  for (const [i, page] of pages.entries()) {
    await expect.poll(() => page.evaluate(() => window.voiceProbe.descriptions)).toBeGreaterThan(previous[i]!);
    await expect.poll(() => page.evaluate(() => window.voiceProbe.pcs[0]?.signalingState)).toBe("stable");
    expect(await page.evaluate(() => window.voiceProbe.pcs.length)).toBe(1);
    const before = (await audioStats(page))[0]!.energy;
    await expect.poll(async () => (await audioStats(page))[0]!.energy).toBeGreaterThan(before + 0.01);
  }

  await second.evaluate(() => { window.voiceProbe.holdBind = true; });
  await dropSocket(second);
  await expect.poll(() => second.evaluate(() => Boolean(window.voiceProbe.heldBind)), { timeout: 10_000 }).toBe(true);
  await expect(panel(second)).toContainText("Reconnecting");
  const firstRelease = second.waitForResponse((response) => response.url().includes("/leave?generation="));
  await button(second, "Leave call").click();
  await released(second);
  expect((await firstRelease).status()).toBe(204);
  const secondRelease = second.waitForResponse((response) => response.url().includes("/leave?generation="));
  await second.evaluate(() => window.voiceProbe.heldBind?.());
  expect((await secondRelease).status()).toBe(204);
  await expect(panel(first)).toContainText("1 participant");
  await header(second).getByRole("button", { name: "Join call" }).click();
  await Promise.all(pages.map((page) => connected(page)));
  for (const page of pages) {
    await button(page, "Leave call").click();
    await released(page);
  }
});

test("outsiders cannot discover or enter a group call and device revocation closes active media", async ({ user }) => {
  test.setTimeout(65_000);
  const first = await user("blaire");
  const member = await user("river");
  const outsider = await user("lane");
  await joinPair(first, member, "Restricted");
  const group = "/api/groups/" + await activeGroupId(first);
  await start(first);
  const calls = await (await first.request.get(group + "/calls/active")).json();
  const call = "/api/calls/" + calls.calls[0].call_id;
  const headers = writeHeaders(outsider);
  expect((await outsider.request.get(group + "/calls/active")).status()).toBe(403);
  expect((await outsider.request.post(group + "/calls", { headers })).status()).toBe(403);
  expect((await outsider.request.get(call + "/participants")).status()).toBe(404);
  expect((await outsider.request.post(call + "/join", { headers })).status()).toBe(404);
  await expect(incoming(outsider)).toHaveCount(0);
  await released(outsider);
  await button(member, "Accept").click();
  await Promise.all([connected(first), connected(member)]);
  const id = (await browserIdentity(member)).device_id;
  await openPage(member, "Settings");
  await member.getByRole("listitem").filter({ hasText: id }).getByRole("button", { name: "Revoke" }).click();
  await expect(button(member, "Sign in")).toBeEnabled();
  await released(member);
  await expect.poll(() => resources(first)).toMatchObject({ peers: 0, players: 0, mics: 1 });
  await expect(panel(first)).toContainText("1 participant");
  await button(first, "Leave call").click();
  await released(first);
});

test("invalid TURN authorization cannot cause relay-only peers to gather or select a direct path", async ({ user }) => {
  test.setTimeout(90_000);
  const first = await user("alex");
  const second = await user("jen");
  await joinPair(first, second, "Unavailable relay");
  await openPage(second, "Settings");
  await second.getByLabel("Relay only").check();
  await second.route("**/turn-credentials?relay_only=true", async (route) => {
    const response = await route.fetch();
    const data = await response.json();
    for (const server of data.ice_servers) server.credential = "deliberately-invalid";
    await route.fulfill({ response, json: data });
  });
  await start(first);
  await button(second, "Accept").click();
  // A denied allocation can stay in "gathering" until the next ICE restart.
  // Check every emitted candidate through to the end of the retry budget.
  await expect.poll(() => second.evaluate(() => window.voiceProbe.iceErrors), { timeout: 25_000 }).toBeGreaterThan(0);
  await expect(panel(second)).toContainText("Connection failed", { timeout: 55_000 });
  await expect(button(second, "Retry audio")).toBeEnabled();
  expect(await second.evaluate(() => window.voiceProbe.restarts)).toBe(3);
  expect(await second.evaluate(() => window.voiceProbe.established)).toBe(0);
  expect(await second.evaluate(() => window.voiceProbe.directCandidates)).toBe(0);
  const result = await second.evaluate(async () => {
    const pc = window.voiceProbe.pcs[0]!;
    const stats = await pc.getStats();
    const paths = [...stats.values()].filter((r) => r.type === "local-candidate" && r.candidateType !== "relay");
    return { direct: paths.length, policy: pc.getConfiguration().iceTransportPolicy, state: pc.connectionState };
  });
  expect(result.direct).toBe(0);
  expect(result.policy).toBe("relay");
  expect(result.state).not.toBe("connected");
  await expect(panel(second)).not.toContainText("2 connected");
  expect((await audioStats(second))[0]!.energy).toBe(0);
  for (const page of [first, second]) {
    await button(page, "Leave call").click();
    await released(page);
  }
});

test("leaving while permission or admission is pending stops late capture and releases late reservations", async ({ user }) => {
  test.setTimeout(60_000);
  const page = await user("ari");
  await createGroup(page, "Cancel setup");
  await expect(button(page, "Call")).toBeEnabled();
  const url = "/api/groups/" + await activeGroupId(page) + "/calls";
  let requests = 0;
  page.on("request", (request) => { if (request.url().includes(url + "?slot=")) requests++; });
  await page.evaluate(() => { window.voiceProbe.delayCapture = true; });
  await button(page, "Call").click();
  await expect.poll(() => page.evaluate(() => Boolean(window.voiceProbe.grantCapture))).toBe(true);
  await button(page, "Leave call").click();
  await expect(button(page, "Call")).toBeDisabled();
  await page.evaluate(() => window.voiceProbe.grantCapture?.());
  await expect.poll(() => page.evaluate(() => window.voiceProbe.microphones.length)).toBe(1);
  await released(page);
  await expect(button(page, "Call")).toBeEnabled();
  expect(requests).toBe(0);

  const reserved = hold();
  const respond = hold();
  await page.route("**" + url + "?slot=*", async (route) => {
    const response = await route.fetch();
    expect(response.status()).toBe(200);
    reserved.release();
    await respond.untilReleased;
    await route.fulfill({ response });
  }, { times: 1 });
  await button(page, "Call").click();
  await reserved.untilReleased;
  const releasedLease = page.waitForResponse((response) => response.url().includes("/leave?generation="));
  try {
    await button(page, "Leave call").click();
    await released(page);
  } finally {
    respond.release();
  }
  expect((await releasedLease).status()).toBe(204);
  await expect(button(page, "Call")).toBeEnabled();
  expect(requests).toBe(1);
  expect((await (await page.request.get(url + "/active")).json()).calls).toEqual([]);
  await start(page);
  await button(page, "Leave call").click();
  await released(page);
});

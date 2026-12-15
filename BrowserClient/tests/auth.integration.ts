import { randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import type { BrowserContext, Page } from "@playwright/test";

const cookieName = "__Host-chat-session";
const password = "test-only long passphrase";

async function submitCredentials(page: Page, username: string, register = false) {
  await page.goto("/");
  if (register) await page.getByRole("button", { name: "Create account" }).click();
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  const submit = page.getByRole("button", { name: register ? "Register" : "Sign in", exact: true });
  const authentication = page.waitForResponse((response) => response.request().method() === "POST"
    && response.url().endsWith(register ? "/api/browser/signup" : "/api/browser/signin"));
  await submit.click();
  const response = await authentication;
  if (response.status() === 429) {
    // The HTTPS suite's browser contexts share a single proxy address and its rate limit.
    const delay = Number(response.headers()["retry-after"]) * 1_000;
    expect(delay).toBeGreaterThan(0);
    test.setTimeout(test.info().timeout + delay);
    await new Promise<void>((resolve) => setTimeout(resolve, delay));
    await submit.click();
  }
}

async function approveSignIn(root: Page, requester: Page, passphrase?: string) {
  const prompt = root.getByRole("region", { name: "Browser sign-in requests" });
  const code = requester.getByText("Sign-in code", { exact: false }).locator("strong");
  await expect(code).toHaveText(/^[0-9]{6}$/);
  const approve = prompt.getByRole("button", { name: "Approve sign-in" });
  const setup = prompt.getByRole("button", { name: "Enable automatic history transfer" });
  await expect(approve.and(root.locator(":enabled")).or(setup)).toBeVisible();
  if (await setup.isVisible()) {
    if (passphrase) await prompt.getByLabel("History backup passphrase").fill(passphrase);
    await setup.click();
  }
  await prompt.getByLabel("Sign-in code").fill(await code.innerText());
  await approve.click();
}

async function authenticate(page: Page, username: string, register = false, root?: Page) {
  await submitCredentials(page, username, register);
  if (root) {
    await keepSession(root, username);
    await approveSignIn(root, page);
  }
  return signedInDevice(page, username);
}

async function signedInDevice(page: Page, username: string) {
  await expect(profile(page)).toContainText(username);
  const session = await page.request.get("/api/browser/session");
  expect(session.ok()).toBe(true);
  const { device_id } = await session.json() as { device_id: string };
  expect(device_id).toMatch(/^browser-[a-f0-9]{32}$/);
  return device_id;
}

function profile(page: Page) {
  return page.getByRole("complementary", { name: "Workspace sidebar" }).locator("footer");
}

function groups(page: Page) {
  return page.getByRole("navigation", { name: "Groups", exact: true });
}

function activeGroup(page: Page) {
  return groups(page).getByRole("button").and(page.locator('[aria-current="page"]'));
}

async function activeGroupId(page: Page) {
  const id = await activeGroup(page).getAttribute("value");
  if (!id) throw new Error("Missing selected group ID.");
  return id;
}

async function openGroup(page: Page, name: string) {
  await groups(page).getByRole("button", { name, exact: true }).click();
}

async function openPage(page: Page, name: "Friends" | "Inbox" | "Settings") {
  await page.getByRole("complementary", { name: "Workspace sidebar" }).getByRole("button", { name, exact: true }).click();
}

async function openSettings(page: Page, tab: "Manage devices" | "Recover history") {
  await openPage(page, "Settings");
  await page.getByRole("tablist", { name: "Settings" }).getByRole("tab", { name: tab }).click();
}

async function createGroup(page: Page, name: string) {
  await page.getByRole("button", { name: "Create group chat" }).click();
  const dialog = page.getByRole("dialog", { name: "Create group chat" });
  await dialog.getByLabel("Group name").fill(name);
  await dialog.getByRole("button", { name: "Create", exact: true }).click();
}

async function pauseDeviceJoins(page: Page) {
  await page.route("**/api/groups/*/device-joins", (route) =>
    route.request().method() === "POST" ? route.fulfill({ status: 503 }) : route.continue());
}

test("root device reviews browser sign-ins live and can deny or require the matching code", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  const rootContext = await browser.newContext({ baseURL });
  const newContext = await browser.newContext({ baseURL, userAgent: "Mozilla/5.0 (Android) Firefox/132.0" });
  const username = "root-device-browser";
  try {
    const root = await rootContext.newPage();
    const requester = await newContext.newPage();
    const connected = firstLiveSync(root);
    const rootId = await authenticate(root, username, true);
    await connected;
    await openSettings(root, "Manage devices");
    const device = deviceRow(root, rootId);
    await expect(device).toContainText("Root device");
    await device.getByRole("button", { name: "Add label" }).click();
    await device.getByLabel("Device label").fill("Desk browser");
    await device.getByRole("button", { name: "Save label" }).click();
    await expect(device).toContainText("Desk browser");

    const prompt = root.getByRole("region", { name: "Browser sign-in requests" });
    const code = requester.getByText("Sign-in code", { exact: false }).locator("strong");
    await submitCredentials(requester, username);
    await keepSession(root, username);
    await expect(requester.getByRole("heading", { name: "Check Desk browser" })).toBeVisible();
    await expect(code).toHaveText(/^[0-9]{6}$/);
    await expect(prompt).toContainText("Firefox on Android");
    await expect(prompt.locator("time")).toHaveAttribute("datetime", /T/);
    await expect(prompt).toContainText("authorizes it to join your groups");
    await expect(prompt).toContainText("authorizes transfer of your encrypted personal history backup");
    await expect(profile(requester)).toHaveCount(0);
    expect((await requester.request.get("/api/browser/login-requests")).status()).toBe(403);
    const originalCode = await code.innerText();
    await requester.reload();
    await expect(code).toHaveText(originalCode);
    await prompt.getByRole("button", { name: "Enable automatic history transfer" }).click();
    await prompt.getByLabel("Sign-in code").fill(originalCode === "000000" ? "000001" : "000000");
    await prompt.getByRole("button", { name: "Approve sign-in" }).click();
    await expect(prompt.getByRole("alert")).toHaveText("The sign-in code did not match");
    await prompt.getByLabel("Sign-in code").clear();
    await prompt.getByRole("button", { name: "Deny sign-in" }).click();
    await expect(requester.getByRole("status")).toHaveText("Sign-in denied.");
    expect((await requester.request.get("/api/browser/login-history")).status()).toBe(403);
    await expect(code).toHaveCount(0);
    await requester.getByRole("button", { name: "Back to sign-in" }).click();

    await submitCredentials(requester, username);
    await keepSession(root, username);
    await expect(prompt.getByRole("button", { name: "Approve sign-in" })).toBeVisible();
    await requester.getByRole("button", { name: "Cancel sign-in" }).click();
    await expect(prompt).toHaveCount(0);

    const newId = await authenticate(requester, username, false, root);
    expect(newId).not.toBe(rootId);
    await expect(requester.getByLabel("Personal history sync")).toHaveText("No personal history backup");
    await requester.reload();
    await expect(requester.getByLabel("Personal history sync")).toHaveText("No personal history backup");
    await openSettings(requester, "Manage devices");
    await expect(deviceRow(requester, newId)).toContainText("Approved for groups");
    await expect(requester.getByRole("button", { name: "Set this browser as root device" })).toHaveCount(0);
  } finally {
    await Promise.all([rootContext.close(), newContext.close()]);
  }
});

test("a migrated approved browser can set up the first root device", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  const rootContext = await browser.newContext({ baseURL });
  const newContext = await browser.newContext({ baseURL });
  const username = "migrated-root-browser";
  try {
    const trusted = await rootContext.newPage();
    const requester = await newContext.newPage();
    await trusted.goto("/");
    await trusted.evaluate(async (account) => {
      await new Promise<void>((resolve, reject) => {
        const open = indexedDB.open("group-chat-browser", 1);
        open.onupgradeneeded = () => { open.result.createObjectStore("devices"); };
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          const transaction = open.result.transaction("devices", "readwrite");
          transaction.objectStore("devices").put({ seed: Uint8Array.from({ length: 32 }, (_, i) => i) }, account);
          transaction.oncomplete = () => { open.result.close(); resolve(); };
          transaction.onabort = () => { open.result.close(); reject(transaction.error); };
        };
      });
    }, username);
    const trustedId = await authenticate(trusted, username);
    expect(trustedId).toBe("browser-" + "9".repeat(32));
    await submitCredentials(requester, username);
    await expect(requester.getByRole("alert")).toContainText("already approved browser");
    await expect(profile(requester)).toHaveCount(0);
    await openSettings(trusted, "Manage devices");
    await trusted.getByRole("button", { name: "Set this browser as root device" }).click();
    await expect(deviceRow(trusted, trustedId)).toContainText("Root device");
    await newContext.clearCookies();
    expect(await authenticate(requester, username, false, trusted)).not.toBe(trustedId);
  } finally {
    await Promise.all([rootContext.close(), newContext.close()]);
  }
});

test("profiles share an account and keep separate identities across reload, renewal and revocation", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser authentication test URL.");
  const firstContext = await browser.newContext({ baseURL });
  const secondContext = await browser.newContext({ baseURL, userAgent: "Device metadata unavailable" });
  try {
    const first = await firstContext.newPage();
    const second = await secondContext.newPage();
    const one = await authenticate(first, "shared-account", true);
    const two = await authenticate(second, "shared-account", false, first);
    expect(two).not.toBe(one);
    await openSettings(first, "Manage devices");
    await openSettings(second, "Manage devices");
    const firstDevices = first.getByRole("region", { name: "Devices" });
    const firstRow = firstDevices.getByRole("listitem").filter({ hasText: one });
    const secondRow = firstDevices.getByRole("listitem").filter({ hasText: two });
    await expect(firstRow).toContainText(/Chrome on (Linux|macOS|Windows)/);
    await expect(firstRow).toContainText("Current device");
    await firstRow.getByRole("button", { name: "Add label" }).click();
    await firstRow.getByLabel("Device label").fill("  Primary browser  ");
    await firstRow.getByRole("button", { name: "Save label" }).click();
    await expect(firstRow.getByText("Primary browser", { exact: true })).toBeVisible();
    await firstRow.getByRole("button", { name: "Edit label" }).click();
    await expect(firstRow.getByLabel("Device label")).toHaveValue("Primary browser");
    await firstRow.getByLabel("Device label").fill("Work browser");
    await firstRow.getByRole("button", { name: "Save label" }).click();
    await expect(firstRow.getByText("Work browser", { exact: true })).toBeVisible();
    const secondDevices = second.getByRole("region", { name: "Devices" });
    await secondDevices.getByRole("button", { name: "Refresh devices" }).click();
    await expect(secondDevices.getByText("Work browser", { exact: true })).toBeVisible();
    const unnamed = secondDevices.getByRole("listitem").filter({ hasText: two });
    await expect(unnamed).toContainText("Browser device");
    await expect(unnamed).toContainText("Current device");

    const original = (await firstContext.cookies()).find((cookie) => cookie.name === cookieName);
    expect(original).toMatchObject({ httpOnly: true, secure: true, sameSite: "Strict", path: "/" });
    expect(original!.expires).toBeGreaterThan(Date.now() / 1000);
    expect(await first.evaluate(() => document.cookie)).not.toContain(cookieName);

    const readingPeople = hold();
    const stalePeople = hold();
    await first.route("**/api/browser/friend-requests", async (route) => {
      readingPeople.release();
      await stalePeople.untilReleased;
      await route.fulfill({ status: 401, json: { detail: "Invalid browser session" } });
    }, { times: 1 });
    try {
      await first.reload();
      await openPage(first, "Settings");
      await expect(first.locator("p code")).toHaveText(one);
      await readingPeople.untilReleased;
      const renewedResponse = first.waitForResponse((response) => response.url().endsWith("/api/browser/session/renew"));
      await first.getByRole("button", { name: "Renew session" }).click();
      expect((await renewedResponse).status()).toBe(200);
      const staleResponse = first.waitForResponse((response) => response.url().endsWith("/api/browser/friend-requests")
        && response.status() === 401);
      stalePeople.release();
      await staleResponse;
    } finally {
      stalePeople.release();
    }
    expect((await firstContext.cookies()).find((cookie) => cookie.name === cookieName)?.value).not.toBe(original!.value);
    await expect(first.locator("p code")).toHaveText(one);
    await expect(first.getByRole("button", { name: "Sign out" })).toBeEnabled();
    await first.reload();
    await openPage(first, "Settings");
    await expect(firstRow.getByText("Work browser", { exact: true })).toBeVisible();
    await secondRow.getByRole("button", { name: "Revoke" }).click();
    await expect(secondRow).toContainText("Revoked");
    await second.reload();
    await expect(second.getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
    expect((await second.request.get("/api/users")).status()).toBe(401);

    await first.getByRole("button", { name: "Sign out" }).click();
    await expect(first.getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
    expect((await firstContext.cookies()).find((cookie) => cookie.name === cookieName)).toBeUndefined();
    expect(await authenticate(first, "shared-account")).toBe(one);
  } finally {
    await firstContext.close();
    await secondContext.close();
  }
});

test("Settings tabs are keyboard accessible and revoking the current device clears the session", async ({ page }) => {
  await page.routeWebSocket("**/api/browser/live", () => {});
  const device = await authenticate(page, "settings-current-device", true);
  await openPage(page, "Settings");

  const tabs = page.getByRole("tablist", { name: "Settings" });
  const manage = tabs.getByRole("tab", { name: "Manage devices" });
  const recover = tabs.getByRole("tab", { name: "Recover history" });
  const devices = page.getByRole("tabpanel", { name: "Manage devices" });
  const history = page.getByRole("tabpanel", { name: "Recover history" });
  await expect(page.getByRole("heading", { level: 1, name: "Settings" })).toBeVisible();
  await expect(tabs.getByRole("tab")).toHaveText(["Manage devices", "Recover history"]);
  await expect(manage).toHaveAttribute("aria-selected", "true");
  await expect(devices.getByRole("region", { name: "Devices" })).toBeVisible();
  await expect(history).toBeHidden();

  await manage.press("ArrowRight");
  await expect(recover).toBeFocused();
  await expect(recover).toHaveAttribute("aria-selected", "true");
  await expect(devices).toBeHidden();
  await expect(history.getByRole("button", { name: "Request history pairing" })).toBeVisible();
  await recover.press("Home");
  await expect(manage).toBeFocused();

  const current = devices.getByRole("listitem").filter({ hasText: device });
  await expect(current).toContainText("Current device");
  const revoked = page.waitForResponse((response) => response.request().method() === "DELETE"
    && response.url().endsWith("/api/browser/devices/" + device));
  await current.getByRole("button", { name: "Revoke" }).click();
  expect((await revoked).status()).toBe(204);
  const signIn = page.getByRole("button", { name: "Sign in", exact: true });
  await expect(signIn).toBeEnabled();
  await expect(tabs).toHaveCount(0);
  expect((await page.context().cookies()).find((cookie) => cookie.name === cookieName)).toBeUndefined();
  expect((await page.request.get("/api/browser/session")).status()).toBe(401);
  await page.reload();
  await expect(signIn).toBeEnabled();
});

test("Friends and Inbox share live requests, invitation eligibility, and presence across browser profiles", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser authentication test URL.");
  test.setTimeout(60_000);
  const senderContext = await browser.newContext({ baseURL });
  const recipientContext = await browser.newContext({ baseURL });
  const otherContext = await browser.newContext({ baseURL });
  try {
    const sender = await senderContext.newPage();
    const recipient = await recipientContext.newPage();
    const other = await otherContext.newPage();
    await authenticate(sender, "people-sender", true);
    const recipientDevice = await authenticate(recipient, "people-recipient", true);
    const otherDevice = await authenticate(other, "people-recipient", false, recipient);
    expect(otherDevice).not.toBe(recipientDevice);
    // Let the invitation's original recipient observe the group before this device enrolls.
    await pauseDeviceJoins(recipient);

    const views = (page: Page) => page.getByRole("group", { name: "Friends views" });
    const inboxButton = (page: Page) => page.getByRole("navigation", { name: "Workspace" })
      .getByRole("button", { name: "Inbox", exact: true });
    const requests = (page: Page) => page.getByRole("list", { name: "Incoming friend requests" });
    const sentRequests = sender.getByRole("list", { name: "Sent friend requests" });
    async function search(page: Page, username: string) {
      await openPage(page, "Friends");
      await views(page).getByRole("button", { name: "Add friends" }).click();
      const discover = page.getByRole("region", { name: "Discover users" });
      await discover.getByLabel("Search by username").fill(username);
      await discover.getByRole("button", { name: "Search", exact: true }).click();
      return discover.getByRole("list", { name: "Search results" });
    }

    await expect(views(sender).getByRole("button")).toHaveText(["Online", "All friends", "Add friends"]);
    await expect(views(sender).getByRole("button", { name: "Online" })).toHaveAttribute("aria-pressed", "true");
    await expect(sender.getByRole("region", { name: "Online friends" }).getByText("No friends yet.")).toBeVisible();
    await search(sender, "PEOPLE-SENDER");
    await expect(sender.getByText("No matching usernames were found.")).toBeVisible();
    await sender.route("**/api/browser/discover?*", (route) => route.fulfill({
      status: 503, json: { detail: "Discovery temporarily unavailable" },
    }), { times: 1 });
    await search(sender, "people-recipient");
    await expect(sender.getByRole("alert")).toHaveText("Discovery temporarily unavailable");

    await openPage(recipient, "Inbox");
    for (const name of ["Friend requests", "Group invitations", "Sent"]) {
      await expect(recipient.getByRole("region", { name, exact: true })).toBeVisible();
    }
    await expect(inboxButton(recipient)).toHaveText("Inbox");
    const results = await search(sender, "  @PEOPLE-RECIP  ");
    await results.getByRole("button", { name: "Send request" }).click();
    await expect(results).toContainText("Request pending");
    await openPage(sender, "Inbox");
    await expect(sentRequests).toContainText("@people-recipient");
    await expect(inboxButton(sender)).toHaveText("Inbox");

    await expect(requests(recipient)).toContainText("@people-sender");
    await expect(inboxButton(recipient)).toHaveAccessibleDescription("1 awaiting your response");
    await requests(recipient).getByRole("button", { name: "Decline", exact: true }).click();
    await expect(requests(recipient)).toHaveCount(0);
    await expect(inboxButton(recipient)).toHaveText("Inbox");
    await expect(sentRequests).toContainText("Request declined");

    await openPage(sender, "Friends");
    await results.getByRole("button", { name: "Send request" }).click();
    await expect(results).toContainText("Request pending");
    await expect(inboxButton(other)).toHaveAccessibleDescription("1 awaiting your response");
    const otherResults = await search(other, "PEOPLE-SENDER");
    await otherResults.getByRole("button", { name: "Respond in Inbox" }).click();
    await requests(other).getByRole("button", { name: "Accept", exact: true }).click();
    await expect(requests(other)).toHaveCount(0);
    await openPage(other, "Friends");
    await expect(otherResults).toContainText("Already friends");
    await views(other).getByRole("button", { name: "Online" }).click();
    await expect(other.getByRole("list", { name: "Friends", exact: true })).toContainText("@people-sender");

    await expect(requests(recipient)).toHaveCount(0);
    await expect(inboxButton(recipient)).toHaveText("Inbox");
    await openPage(recipient, "Friends");
    await expect(recipient.getByRole("list", { name: "Friends", exact: true })).toContainText("@people-sender");
    await openPage(sender, "Inbox");
    await expect(sentRequests).toContainText("Request accepted");
    await openPage(sender, "Friends");
    await expect(results).toContainText("Already friends");
    await views(sender).getByRole("button", { name: "Online" }).click();
    await expect(sender.getByRole("list", { name: "Friends", exact: true })).toContainText("@people-recipient");

    await createGroup(sender, "Friends group");
    await expect(activeGroup(sender)).toHaveText("Friends group");
    await openPage(sender, "Friends");
    const friend = sender.getByRole("list", { name: "Friends", exact: true }).getByRole("listitem");
    await friend.getByRole("button", { name: "Invite to group" }).click();
    const picker = sender.getByRole("dialog", { name: "Invite to group" });
    const choice = picker.getByLabel("Group to invite to");
    await choice.selectOption({ label: "Friends group" });
    await picker.getByRole("button", { name: "Send invitation" }).click();
    await expect(picker).toHaveCount(0);
    await expect(friend.getByRole("button", { name: "Invite to group" })).toHaveCount(0);
    await createGroup(sender, "Another eligible group");
    await expect(activeGroup(sender)).toHaveText("Another eligible group");
    await openPage(sender, "Friends");
    await friend.getByRole("button", { name: "Invite to group" }).click();
    await expect(choice.getByRole("option")).toHaveText(["Select a group", "Another eligible group"]);
    await picker.getByRole("button", { name: "Cancel" }).click();

    await openPage(sender, "Inbox");
    await openPage(recipient, "Inbox");
    const sent = sender.getByRole("list", { name: "Sent group invitations" });
    await expect(sent).toContainText("Invitation pending");
    await expect(recipient.getByRole("list", { name: "Incoming group invitations" })).toContainText("@people-sender");
    await expect(recipient.getByRole("button", { name: "Accept invitation" })).toBeVisible();
    await expect(inboxButton(recipient)).toHaveAccessibleDescription("1 awaiting your response");
    const publication = "**/api/groups/*/epochs/1";
    const delivery = "**/api/membership-inbox";
    await sender.route(publication, (route) => route.fulfill({
      status: 503, json: { detail: "Publication temporarily unavailable" },
    }));
    await other.route(delivery, (route) => route.fulfill({ json: [] }));
    await openPage(other, "Inbox");
    const acceptance = other.waitForRequest((request) => request.method() === "PUT" && request.url().endsWith("/decision"));
    await other.getByRole("button", { name: "Accept invitation" }).click();
    await expect(sent).toContainText("Joining");
    await expect(other.getByRole("list", { name: "Incoming group invitations" })).toContainText("Joining");
    await expect(recipient.getByRole("button", { name: "Accept invitation" })).toHaveCount(0);
    await expect(inboxButton(recipient)).toHaveText("Inbox");
    await expect(inboxButton(sender)).toHaveText("Inbox");
    const accepted = await acceptance;
    expect((await recipient.request.put(accepted.url(), {
      headers: { Origin: baseURL, "X-Chat-CSRF": "1" }, data: accepted.postDataJSON(),
    })).status()).toBe(409);

    const enrolledRemotely = other.waitForResponse(async (response) => response.url().endsWith("/api/invitations")
      && response.ok() && (await response.json() as { status: string }[]).some(({ status }) => status === "completed"));
    await sender.unroute(publication);
    await sync(sender);
    await enrolledRemotely;
    await expect(sent).toContainText("Enrollment complete");
    const otherInvitations = other.getByRole("list", { name: "Incoming group invitations" });
    await expect(otherInvitations).toContainText("Joining");
    await expect(groups(other).getByRole("button", { name: "Friends group" })).toContainText("Joining…");
    await other.unroute(delivery);
    await sync(other);
    await expect(activeGroup(other)).toHaveText("Friends group");
    await openPage(other, "Inbox");
    await expect(otherInvitations).toContainText("Enrollment complete");
    await openGroup(other, "Friends group");
    await expect(other.getByText("Epoch 1", { exact: true })).toBeVisible();
    await expect(groups(recipient).getByRole("button", { name: "Friends group" })).toContainText("Joining…");
    expect(await (await recipient.request.get("/api/membership-inbox")).json()).toEqual([]);
    await openGroup(sender, "Friends group");
    await send(sender, "The accepting browser joined first");
    await expect(other.getByText("The accepting browser joined first", { exact: true })).toBeVisible();

    await openPage(sender, "Friends");
    const filters = views(sender);
    await expect(friend.getByText("Online", { exact: true })).toBeVisible();
    await recipient.close();
    await expect(friend).toContainText("@people-recipient");
    await other.close();
    await expect(friend).toHaveCount(0);
    await expect(sender.getByText("No friends are online.")).toBeVisible();
    await filters.getByRole("button", { name: "All friends", exact: true }).click();
    await expect(friend.getByText("Offline", { exact: true })).toBeVisible();
    await filters.getByRole("button", { name: "Online", exact: true }).click();
    await expect(friend).toHaveCount(0);
    const returning = await otherContext.newPage();
    await returning.goto("/");
    await expect(profile(returning)).toContainText("people-recipient");
    await expect(friend.getByText("Online", { exact: true })).toBeVisible();
    await filters.getByRole("button", { name: "All friends", exact: true }).click();
    await expect(friend.getByText("Online", { exact: true })).toBeVisible();
  } finally {
    await senderContext.close();
    await recipientContext.close();
    await otherContext.close();
  }
});

test("sidebar creation preserves filtered selections and retries only failed invitations in the new group", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser authentication test URL.");
  test.setTimeout(65_000);
  const [founderContext, firstContext, secondContext] = await Promise.all(
    [browser.newContext({ baseURL }), browser.newContext({ baseURL }), browser.newContext({ baseURL })],
  );
  const headers = { Origin: baseURL, "X-Chat-CSRF": "1" };
  const room = "Same group name";
  try {
    await founderContext.routeWebSocket("**/api/browser/live", () => {});
    const founder = await founderContext.newPage();
    const first = await firstContext.newPage();
    const second = await secondContext.newPage();
    await authenticate(founder, "create-founder", true);
    await authenticate(first, "create-alex", true);
    await authenticate(second, "create-briar", true);

    async function makeFriend(friend: Page) {
      const session = await friend.request.get("/api/browser/session");
      const { account_id } = await session.json() as { account_id: string };
      expect((await founder.request.post("/api/browser/friend-requests", {
        headers, data: { recipient_id: account_id },
      })).ok()).toBe(true);
      const requests = await friend.request.get("/api/browser/friend-requests");
      const { incoming } = await requests.json() as { incoming: { request_id: string }[] };
      expect(incoming).toHaveLength(1);
      expect((await friend.request.put("/api/browser/friend-requests/" + incoming[0]!.request_id + "/decision", {
        headers, data: { decision: "accept" },
      })).ok()).toBe(true);
      return account_id;
    }
    const alex = await makeFriend(first);
    const briar = await makeFriend(second);
    await sync(founder);

    await createGroup(founder, room);
    const original = await activeGroupId(founder);
    const originalInvitations = await founder.request.get("/api/invitations");
    expect(originalInvitations.ok()).toBe(true);
    expect(await originalInvitations.json()).toEqual([]);

    const registrationStarted = hold();
    const releaseRegistration = hold();
    const registrations: { id: string; body: string | null }[] = [];
    const sent: { id: string; account: string }[] = [];
    await founder.route(/\/api\/groups\/[0-9a-f-]+$/, async (route) => {
      if (route.request().method() !== "PUT") return route.continue();
      const id = route.request().url().split("/").at(-1)!;
      registrations.push({ id, body: route.request().postData() });
      if (registrations.length !== 1) return route.continue();
      registrationStarted.release();
      await releaseRegistration.untilReleased;
      expect((await route.fetch()).ok()).toBe(true);
      await route.abort();
    });
    await founder.route("**/api/groups/*/invitations/friends/*", async (route) => {
      const parts = new URL(route.request().url()).pathname.split("/");
      const id = parts.at(-4)!;
      const account = parts.at(-1)!;
      sent.push({ id, account });
      if (account === briar && sent.filter((item) => item.account === briar).length === 1) {
        return route.fulfill({ status: 503, json: { detail: "Invitations temporarily unavailable" } });
      }
      await route.continue();
    });

    await founder.getByRole("button", { name: "Create group chat" }).click();
    const dialog = founder.getByRole("dialog", { name: "Create group chat" });
    await expect(dialog.getByLabel("Group name")).toBeFocused();
    await dialog.getByLabel("Group name").fill(room);
    const search = dialog.getByRole("searchbox", { name: "Search friends" });
    const alexOption = dialog.getByRole("checkbox", { name: "@create-alex" });
    const briarOption = dialog.getByRole("checkbox", { name: "@create-briar" });
    await search.fill(" @CREATE-ALEX ");
    await alexOption.check();
    await expect(briarOption).toHaveCount(0);
    await search.fill("briar");
    await briarOption.check();
    await expect(alexOption).toHaveCount(0);
    await search.fill("no matching friend");
    await expect(dialog.getByText("No friends match your search.")).toBeVisible();
    await expect(dialog.getByText("2 selected")).toBeVisible();
    await search.clear();
    await expect(alexOption).toBeChecked();
    await expect(briarOption).toBeChecked();

    try {
      await dialog.getByRole("button", { name: "Create", exact: true }).click();
      await registrationStarted.untilReleased;
      await expect(dialog.getByRole("button", { name: "Creating…" })).toBeDisabled();
      await dialog.locator("form").evaluate((form: HTMLFormElement) => form.requestSubmit());
      expect(registrations).toHaveLength(1);
      expect(sent).toEqual([]);
    } finally {
      releaseRegistration.release();
    }

    await expect(dialog.getByRole("alert")).toBeVisible();
    await dialog.getByRole("button", { name: "Retry registration" }).click();
    await expect(dialog).toHaveCount(0);
    expect(registrations).toEqual([registrations[0], registrations[0]]);
    const created = registrations[0]!.id;
    expect(created).not.toBe(original);
    expect(await activeGroupId(founder)).toBe(created);
    await expect(groups(founder).getByRole("button", { name: room, exact: true })).toHaveCount(2);
    await expect(founder.getByRole("heading", { level: 1, name: room })).toBeVisible();
    expect(sent).toEqual([{ id: created, account: alex }, { id: created, account: briar }]);

    const failures = founder.getByRole("region", { name: "Invitations to retry" });
    await expect(failures.getByRole("listitem")).toHaveCount(1);
    await expect(failures).toContainText("@create-briar");
    await expect(failures).toContainText("Invitations temporarily unavailable");
    const roster = founder.getByRole("list", { name: "Group members" });
    await expect(roster.getByRole("listitem")).toHaveCount(1);
    await openPage(first, "Inbox");
    await openPage(second, "Inbox");
    const pending = (page: Page) => page.getByRole("list", { name: "Incoming group invitations" });
    await expect(pending(first)).toContainText("Invitation pending");
    await expect(pending(second)).toHaveCount(0);

    await failures.getByRole("button", { name: "Retry invitations" }).click();
    await expect(failures).toHaveCount(0);
    await expect(pending(second)).toContainText("Invitation pending");
    expect(sent).toEqual([{ id: created, account: alex }, { id: created, account: briar }, { id: created, account: briar }]);
    expect(registrations).toHaveLength(2);
    await expect(groups(founder).getByRole("button")).toHaveCount(2);
    const invitations = await founder.request.get("/api/invitations?direction=outgoing");
    expect(invitations.ok()).toBe(true);
    const rows = await invitations.json() as { group_id: string; invitee_account_id: string; status: string }[];
    expect(rows).toHaveLength(2);
    expect(rows).toEqual(expect.arrayContaining([alex, briar].map((account) => expect.objectContaining({
      group_id: created, invitee_account_id: account, status: "pending",
    }))));

    await first.getByRole("button", { name: "Accept invitation" }).click();
    await expect(pending(first)).toContainText("Joining");
    await expect(roster.getByRole("listitem")).toHaveCount(1);
    await sync(founder);
    await groups(founder).locator('button[value="' + created + '"]').click();
    await expect(roster.getByRole("listitem")).toHaveCount(2);
    await expect(roster).toContainText("@create-alex");
  } finally {
    await Promise.all([founderContext.close(), firstContext.close(), secondContext.close()]);
  }
});

test("expired browser sessions require password sign-in and preserve local enrollment", async ({ page }) => {
  test.setTimeout(50_000);
  const deviceId = await authenticate(page, "expiring-account", true);
  await expect.poll(async () => (await page.request.get("/api/browser/session")).status(), { timeout: 40_000 }).toBe(401);
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
  await page.reload();
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
  expect(await authenticate(page, "expiring-account")).toBe(deviceId);
});

async function sync(page: Page) {
  await page.getByRole("button", { name: "Sync chat" }).click();
  await expect(page.getByRole("button", { name: "Sync chat" })).toBeEnabled();
}

async function send(page: Page, text: string) {
  await page.getByLabel("Message", { exact: true }).fill(text);
  await page.getByRole("button", { name: "Send", exact: true }).click();
}

function observeWrites(context: BrowserContext): string[] {
  const bodies: string[] = [];
  context.on("request", (request) => {
    const body = request.postData();
    if (body !== null) bodies.push(body);
  });
  return bodies;
}

async function storedRecord(page: Page, database: string, store: string, id: string): Promise<unknown> {
  return page.evaluate(async ({ database, store, id }) => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const open = indexedDB.open(database, 1);
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
    try {
      return await new Promise<unknown>((resolve, reject) => {
        const read = db.transaction(store).objectStore(store).get(id);
        read.onsuccess = () => {
          const result = read.result as unknown;
          if (result && typeof result === "object" && "offers" in result && result.offers instanceof Map) {
            resolve({ ...result, offers: Object.fromEntries(result.offers as Map<string, unknown>) });
          } else {
            resolve(result);
          }
        };
        read.onerror = () => reject(read.error);
      });
    } finally {
      db.close();
    }
  }, { database, store, id });
}

function expectLocalSecrets(bodies: string[], secrets: Uint8Array[]) {
  expect(secrets).toHaveLength(4);
  for (const secret of secrets) {
    expect(secret).toHaveLength(32);
    const bytes = Buffer.from(secret);
    for (const body of bodies) {
      expect(body).not.toContain(bytes.toString("base64"));
      expect(body).not.toContain(bytes.toString("hex"));
      expect(body).not.toContain(JSON.stringify([...secret]));
    }
  }
}

async function savedGroup(page: Page, device: string, groupId: string) {
  return page.evaluate(async ({ device, groupId }) => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const open = indexedDB.open("group-chat-messages", 1);
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
    try {
      return await new Promise<{
        generation: number | undefined; epoch: number | undefined;
        outbox: { id: string; packet: unknown } | null | undefined; pendingAcks: string[];
        acceptedMessages: number;
      }>((resolve, reject) => {
        const read = db.transaction("chat").objectStore("chat").get(device);
        read.onerror = () => reject(read.error);
        read.onsuccess = () => {
          const data = read.result as {
            groups: {
              id: string;
              state: { epoch: number; ownLeafIndex: number; ratchets: [number, Uint8Array, number][] } | null;
              outbox: { id: string; packet: unknown } | null;
              history: { epoch: number; index: number | null }[];
            }[];
            pendingAcks?: Set<string>;
          } | undefined;
          const group = data?.groups.find((item) => item.id === groupId);
          const state = group?.state;
          resolve({
            generation: state?.ratchets.find(([leaf]) => leaf === state.ownLeafIndex)?.[2],
            epoch: state?.epoch, outbox: group?.outbox, pendingAcks: [...(data?.pendingAcks ?? [])],
            acceptedMessages: group?.history.filter((entry) => entry.epoch === state?.epoch && entry.index !== null).length ?? 0,
          });
        };
      });
    } finally {
      db.close();
    }
  }, { device, groupId });
}

function writeHeaders(page: Page) {
  return { Origin: new URL(page.url()).origin, "X-Chat-CSRF": "1" };
}

async function requestFriend(inviter: Page, accountId: string) {
  const response = await inviter.request.post("/api/browser/friend-requests", {
    headers: writeHeaders(inviter), data: { recipient_id: accountId },
  });
  expect(response.ok()).toBe(true);
}

async function befriend(inviter: Page, invitee: Page) {
  const [sender, recipient] = await Promise.all([browserIdentity(inviter), browserIdentity(invitee)]);
  await requestFriend(inviter, recipient.account_id);
  const response = await invitee.request.get("/api/browser/friend-requests");
  expect(response.ok()).toBe(true);
  const { incoming } = await response.json() as { incoming: { request_id: string; account: { account_id: string } }[] };
  const entry = incoming.find(({ account }) => account.account_id === sender.account_id);
  expect(entry).toBeDefined();
  const accepted = await invitee.request.put("/api/browser/friend-requests/" + entry!.request_id + "/decision", {
    headers: writeHeaders(invitee), data: { decision: "accept" },
  });
  expect(accepted.ok()).toBe(true);
}

async function inviteAccount(inviter: Page, invitee: Page, friendsAlready = false) {
  if (!friendsAlready) await befriend(inviter, invitee);
  const { account_id } = await browserIdentity(invitee);
  await sync(inviter);
  const target = inviter.getByLabel("Friend to invite");
  await expect(target.locator(`option[value="${account_id}"]`)).toHaveCount(1);
  await target.selectOption(account_id);
  await inviter.getByRole("button", { name: "Invite friend", exact: true }).click();
  await expect(target).toHaveValue("");
}

type BrowserIdentity = { device_id: string; account_id: string; username: string; device_challenge: string };
async function browserIdentity(page: Page): Promise<BrowserIdentity> {
  const session = await page.request.get("/api/browser/session");
  expect(session.ok()).toBe(true);
  return await session.json() as BrowserIdentity;
}

async function keepSession(page: Page, username: string) {
  // A signup in another context can wait for the shared rate limit and outlast this session.
  const response = await page.request.get("/api/browser/session");
  if (response.status() === 401) await authenticate(page, username);
  else expect(response.ok()).toBe(true);
}

function deviceRow(page: Page, deviceId: string) {
  return page.getByRole("region", { name: "Devices" }).getByRole("listitem").filter({ hasText: deviceId });
}

async function joinPair(founder: Page, member: Page, name: string) {
  await createGroup(founder, name);
  const [owner, joining] = await Promise.all([browserIdentity(founder), browserIdentity(member)]);
  if (owner.account_id === joining.account_id) {
    // The rotation-boundary test intentionally disconnects this browser's live updates.
    await sync(member);
  } else {
    await inviteAccount(founder, member);
    await sync(member);
    await openPage(member, "Inbox");
    await member.getByRole("button", { name: "Accept invitation" }).click();
    await expect(member.getByRole("button", { name: "Accept invitation" })).toHaveCount(0);
  }
  await sync(founder);
  await openGroup(founder, name);
  await expect(founder.getByText("Epoch 1", { exact: true })).toBeVisible();
  await sync(member);
  await expect(activeGroup(member)).toHaveText(name);
  await expect(member.getByText("Epoch 1", { exact: true })).toBeVisible();
}

test("the signed-in workspace keeps group chat live across pages and fits narrow screens", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(60_000);
  const founderContext = await browser.newContext({ baseURL, viewport: { width: 1280, height: 800 } });
  const memberContext = await browser.newContext({ baseURL });
  try {
    const founder = await founderContext.newPage();
    const member = await memberContext.newPage();
    const title = (page: Page) => page.getByRole("heading", { level: 1 });
    const room = "Workspace room";
    let memberConnections = 0;
    member.on("websocket", (socket) => {
      if (socket.url().endsWith("/api/browser/live")) memberConnections++;
    });
    const founderId = await authenticate(founder, "workspace-navigation", true);
    const memberId = await authenticate(member, "workspace-navigation-peer", true);
    await keepSession(founder, "workspace-navigation");
    expect(memberId).not.toBe(founderId);

    await expect(title(member)).toHaveText("Friends");
    await openPage(member, "Inbox");
    await expect(title(member)).toHaveText("Inbox");
    await openPage(member, "Settings");
    await expect(title(member)).toHaveText("Settings");
    await expect(member.getByRole("region", { name: "Account" }).locator("code")).toHaveText(memberId);
    await openPage(member, "Friends");

    await joinPair(founder, member, room);
    await createGroup(founder, "Second workspace room");
    await expect(title(founder)).toHaveText("Second workspace room");
    await openGroup(founder, room);
    await expect(title(founder)).toHaveText(room);
    await expect(activeGroup(founder)).toHaveText(room);
    const groupId = await activeGroupId(founder);

    await openPage(member, "Inbox");
    await expect(title(member)).toHaveText("Inbox");
    await expect(member.getByRole("textbox", { name: "Message" })).toHaveCount(0);
    await expect.poll(() => memberConnections).toBeGreaterThan(0);
    const connectedBeforeSend = memberConnections;
    const received = member.waitForResponse(async (response) => response.request().method() === "GET"
      && response.url().endsWith("/api/groups/" + groupId + "/epochs/1/messages")
      && response.ok()
      && (await response.json() as { accepted: number }).accepted === 1);
    await send(founder, "Arrived while viewing Inbox");
    await received;
    await openGroup(member, room);
    await expect(title(member)).toHaveText(room);
    await expect(member.getByRole("list", { name: "Messages" })).toContainText("Arrived while viewing Inbox");
    expect(memberConnections).toBe(connectedBeforeSend);
    await send(member, "Reply after returning");
    await expect(founder.getByRole("list", { name: "Messages" })).toContainText("Reply after returning");

    const conversation = founder.getByRole("region", { name: "Conversation" });
    const members = founder.getByRole("region", { name: "Members" });
    const desktopChat = (await conversation.boundingBox())!;
    const desktopMembers = (await members.boundingBox())!;
    expect(desktopChat.x + desktopChat.width).toBeCloseTo(desktopMembers.x, 0);
    expect(desktopMembers.x + desktopMembers.width).toBeCloseTo(1280, 0);
    expect(desktopChat.y + desktopChat.height).toBeCloseTo(800, 0);
    expect(desktopMembers.y + desktopMembers.height).toBeCloseTo(800, 0);

    await founder.setViewportSize({ width: 390, height: 740 });
    const mobileChat = (await conversation.boundingBox())!;
    const mobileMembers = (await members.boundingBox())!;
    expect(mobileMembers.y).toBeCloseTo(mobileChat.y + mobileChat.height, 0);
    expect(mobileMembers.width).toBeCloseTo(390, 0);
    expect(await founder.evaluate(() => document.documentElement.scrollWidth)).toBe(390);
    await expect(conversation.getByRole("button", { name: "Send", exact: true })).toBeEnabled();

    const removedRow = members.getByRole("list", { name: "Group members" }).getByRole("listitem")
      .filter({ has: founder.getByText("@workspace-navigation-peer", { exact: true }) });
    await removedRow.getByRole("button", { name: "Remove member" }).click();
    await expect(member.getByText("Membership ended")).toBeVisible();
    await expect(removedRow).toHaveCount(0);
    await expect(member.getByRole("list", { name: "Group devices" }).getByRole("listitem")).toHaveCount(0);
    expect((await member.request.get("/api/groups/" + groupId + "/roster")).status()).toBe(403);
    await expect(member.getByRole("textbox", { name: "Message" })).toBeDisabled();
    await expect(member.getByRole("button", { name: "Send", exact: true })).toBeDisabled();
    await expect(member.getByRole("list", { name: "Messages" })).toContainText("Reply after returning");
  } finally {
    await founderContext.close();
    await memberContext.close();
  }
});

function firstLiveSync(page: Page): Promise<void> {
  return new Promise((resolve) => {
    page.on("websocket", (socket) => {
      if (!socket.url().endsWith("/api/browser/live")) return;
      socket.on("framereceived", ({ payload }) => { if (payload === "sync") resolve(); });
    });
  });
}

function hold() {
  let release = () => {};
  const untilReleased = new Promise<void>((resolve) => { release = resolve; });
  return { untilReleased, release };
}

async function sendBeforeRotation(page: Page) {
  for (let index = 1; index <= 6; index++) {
    const text = "before rotation " + index;
    await send(page, text);
    await expect(page.getByText(text, { exact: true })).toBeVisible();
  }
}

async function expectEighthMessage(page: Page, group: string, epoch = 2) {
  await send(page, "message eight");
  await expect(page.getByText("message eight", { exact: true })).toBeVisible();
  const receipt = await page.request.get(group + "/messages/8");
  expect(receipt.ok()).toBe(true);
  expect(await receipt.json()).toMatchObject({ epoch, transcript_index: 8 });
}

test("a ready member waits for the longest-connected browser, then rotates when it falls behind", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  const creatorContext = await browser.newContext({ baseURL });
  const memberContext = await browser.newContext({ baseURL });
  const lag = hold();
  try {
    const creator = await creatorContext.newPage();
    const member = await memberContext.newPage();
    const creatorLive = firstLiveSync(creator);
    await authenticate(creator, "lagged-rotation", true);
    await creatorLive;
    const memberLive = firstLiveSync(member);
    const memberId = await authenticate(member, "lagged-rotation", false, creator);
    await memberLive;
    await joinPair(creator, member, "Lagged rotation");
    const groupId = await activeGroupId(creator);
    const group = "/api/groups/" + groupId;
    await sendBeforeRotation(creator);
    await expect(member.getByText("before rotation 6", { exact: true })).toBeVisible();

    // Keep the oldest device authenticated and connected while it is missing message seven.
    await creator.route("**" + group + "/epochs/1/messages", async (route) => {
      const response = await route.fetch();
      const batch = await response.json() as { accepted: number };
      if (batch.accepted === 7) await lag.untilReleased;
      await route.fulfill({ response });
    });
    await member.route("**" + group + "/epochs/1/rotation", async (route) => {
      expect(await savedGroup(member, memberId, groupId)).toMatchObject({ epoch: 1, acceptedMessages: 7 });
      await route.continue();
    });
    const waiting = member.waitForResponse((response) => response.url().endsWith(group + "/epochs/1/rotation"));
    await send(member, "message seven");
    const decision = await waiting;
    expect(decision.ok()).toBe(true);
    expect(await decision.json()).toMatchObject({ token: null, retry_after_ms: expect.any(Number) });
    await expect(member.getByText("Epoch 2", { exact: true })).toBeVisible({ timeout: 15_000 });
    lag.release();
    await expect(creator.getByText("Epoch 2", { exact: true })).toBeVisible();
    await expect(creator.getByText("message seven", { exact: true })).toHaveCount(1);
    await expectEighthMessage(member, group);
    await expect(creator.getByText("message eight", { exact: true })).toHaveCount(1);
  } finally {
    lag.release();
    await Promise.all([creatorContext.close(), memberContext.close()]);
  }
});

for (const winner of ["rotation", "removal"] as const) {
  test(`a held rotation publication loses to a competing ${winner}`, async ({ browser, baseURL }) => {
    if (!baseURL) throw new Error("Missing browser test URL.");
    const creatorContext = await browser.newContext({ baseURL });
    const memberContext = await browser.newContext({ baseURL });
    const held = hold();
    try {
      const creator = await creatorContext.newPage();
      const member = await memberContext.newPage();
      const creatorLive = firstLiveSync(creator);
      const account = `race-${winner}`;
      await authenticate(creator, account, true);
      await creatorLive;
      const memberLive = firstLiveSync(member);
      await authenticate(member, winner === "removal" ? account + "-peer" : account, winner === "removal", winner === "rotation" ? creator : undefined);
      await memberLive;
      if (winner === "removal") await keepSession(creator, account);
      await joinPair(creator, member, `Race with ${winner}`);
      const group = "/api/groups/" + await activeGroupId(creator);
      await sendBeforeRotation(creator);

      let interruptInbox = false;
      let missedInbox = false;
      await creator.route("**/api/membership-inbox", (route) => {
        if (!interruptInbox || missedInbox) return route.continue();
        missedInbox = true;
        return route.abort();
      });
      await creator.route("**" + group + "/epochs/2", async (route) => {
        await held.untilReleased;
        await route.continue();
      });
      const staged = creator.waitForRequest((request) => request.method() === "PUT" && request.url().endsWith(group + "/epochs/2"));
      await send(creator, "message seven");
      expect((await staged).postDataJSON()).toMatchObject({ rotation_token: expect.any(String) });
      const accepted = member.waitForResponse((response) =>
        response.request().method() === "PUT" && response.url().endsWith(group + "/epochs/2") && response.ok());
      if (winner === "removal") {
        const row = member.getByRole("list", { name: "Group members" }).getByRole("listitem")
          .filter({ has: member.getByText("@" + account, { exact: true }) });
        await row.getByRole("button", { name: "Remove member" }).click();
      }
      await accepted;
      const conflict = creator.waitForResponse((response) => response.url().endsWith(group + "/epochs/2"));
      interruptInbox = winner === "removal";
      held.release();
      const response = await conflict;
      expect(response.status()).toBe(409);
      expect(response.headers()["x-archive-rejection"]).toBe("epoch-changed");
      await expect(member.getByText("Epoch 2", { exact: true })).toBeVisible();
      await expect(creator.getByText(winner === "removal" ? "Membership ended" : "Epoch 2", { exact: true })).toBeVisible();
      if (interruptInbox) expect(missedInbox).toBe(true);
      await expectEighthMessage(member, group);
    } finally {
      held.release();
      await Promise.all([creatorContext.close(), memberContext.close()]);
    }
  });
}

test("the first device back after everyone signs out drains seven messages and sends in the next epoch", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  const creatorContext = await browser.newContext({ baseURL });
  const memberContext = await browser.newContext({ baseURL });
  try {
    const creator = await creatorContext.newPage();
    const member = await memberContext.newPage();
    await authenticate(creator, "offline-seven", true);
    const memberId = await authenticate(member, "offline-seven", false, creator);
    await joinPair(creator, member, "Full offline epoch");
    const group = "/api/groups/" + await activeGroupId(creator);
    await openPage(member, "Settings");
    await member.getByRole("button", { name: "Sign out" }).click();
    await expect(member.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
    await member.close();

    await sendBeforeRotation(creator);
    await creator.route("**" + group + "/epochs/2", (route) => route.abort());
    const staged = creator.waitForRequest((request) => request.method() === "PUT" && request.url().endsWith(group + "/epochs/2"));
    await send(creator, "message seven");
    expect((await staged).postDataJSON()).toMatchObject({ rotation_token: expect.any(String) });
    const closed = await creator.request.get(group + "/epochs/1/messages");
    expect(closed.ok()).toBe(true);
    expect(await closed.json()).toMatchObject({ active_epoch: 1, accepted: 7 });
    await openPage(creator, "Settings");
    await creator.getByRole("button", { name: "Sign out" }).click();
    await expect(creator.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
    await creator.close();

    const returning = await memberContext.newPage();
    expect(await authenticate(returning, "offline-seven")).toBe(memberId);
    await expect(returning.getByText("Epoch 2", { exact: true })).toBeVisible();
    const history = returning.getByRole("list", { name: "Messages", exact: true }).getByRole("listitem");
    await expect(history).toHaveCount(7);
    await expect(history.nth(6)).toContainText("message seven");
    await expectEighthMessage(returning, group);
  } finally {
    await Promise.all([creatorContext.close(), memberContext.close()]);
  }
});

test("a queued invitation survives reload and a different reconnecting member completes it", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(75_000);
  const contexts = await Promise.all([1, 2, 3, 4].map(() => browser.newContext({ baseURL })));
  try {
    let [creator, member, newcomer, sibling] = await Promise.all(contexts.map((context) => context.newPage())) as [Page, Page, Page, Page];
    const creatorId = await authenticate(creator, "equal-creator", true);
    const memberConnected = firstLiveSync(member);
    const memberId = await authenticate(member, "equal-member", true);
    await memberConnected;
    const newcomerId = await authenticate(newcomer, "equal-newcomer", true);
    expect(await authenticate(sibling, "equal-newcomer", false, newcomer)).not.toBe(newcomerId);
    // Keep the sibling's automatic device join separate from this invitation race.
    await pauseDeviceJoins(sibling);
    await keepSession(creator, "equal-creator");
    await keepSession(member, "equal-member");
    await joinPair(creator, member, "Equal member room");

    await inviteAccount(member, newcomer);
    await Promise.all([sync(newcomer), sync(sibling)]);
    await Promise.all([openPage(newcomer, "Inbox"), openPage(sibling, "Inbox")]);
    await expect(sibling.getByRole("button", { name: "Accept invitation" })).toBeVisible();
    const inviteDecision = newcomer.waitForResponse((response) => response.request().method() === "PUT"
      && response.url().endsWith("/decision") && response.ok());
    const groupId = await activeGroupId(member);
    await Promise.all([creator.close(), member.close()]);
    await newcomer.getByRole("button", { name: "Accept invitation" }).click();
    const decision = await (await inviteDecision).json() as { invitation_id: string };
    const invitationPath = "/api/invitations/" + decision.invitation_id;
    const inbox = newcomer.getByRole("list", { name: "Incoming group invitations" });
    await expect(inbox).toContainText("Joining");
    await newcomer.reload();
    await openPage(newcomer, "Inbox");
    await expect(inbox).toContainText("Joining");
    expect(await (await newcomer.request.get(invitationPath)).json()).toMatchObject({
      status: "accepted", invitee_user_id: newcomerId,
    });
    await sync(sibling);
    await expect(sibling.getByRole("button", { name: "Accept invitation" })).toHaveCount(0);

    const epochPath = "**/api/groups/" + groupId + "/epochs/2";
    const creatorReady = hold();
    const memberReady = hold();
    const creatorCommitted = hold();
    creator = await contexts[0]!.newPage();
    member = await contexts[1]!.newPage();
    await creator.route(epochPath, async (route) => {
      creatorReady.release();
      await memberReady.untilReleased;
      const response = await route.fetch();
      creatorCommitted.release();
      await route.fulfill({ response });
    }, { times: 1 });
    await member.route(epochPath, async (route) => {
      memberReady.release();
      await creatorCommitted.untilReleased;
      await route.continue();
    }, { times: 1 });
    const competing = member.waitForResponse((response) => response.request().method() === "PUT"
      && response.url().endsWith("/" + groupId + "/epochs/2"));
    try {
      await creator.goto("/");
      await creatorReady.untilReleased;
      await member.goto("/");
      expect((await competing).status()).toBe(409);
    } finally {
      memberReady.release();
      creatorCommitted.release();
    }
    await expect(newcomer.getByRole("heading", { level: 1, name: "Equal member room" })).toBeVisible();
    await expect(newcomer.getByText("Epoch 2", { exact: true })).toBeVisible();
    expect(await activeGroupId(newcomer)).toBe(groupId);
    expect(await (await newcomer.request.get(invitationPath)).json()).toMatchObject({
      status: "completed", committer_user_id: creatorId, invitee_user_id: newcomerId,
    });
    expect(await (await sibling.request.get("/api/membership-inbox")).json()).toEqual([]);

    await expect(member.getByText("Epoch 2", { exact: true })).toBeVisible();
    const group = "/api/groups/" + groupId;
    await creator.close();
    await sendBeforeRotation(member);
    await send(member, "message seven");
    await expect(member.getByText("Epoch 3", { exact: true })).toBeVisible();
    await expectEighthMessage(member, group, 3);
    await expect(newcomer.getByText("message eight", { exact: true })).toBeVisible();

    const returning = await contexts[0]!.newPage();
    await returning.goto("/");
    await expect(returning.getByText("message eight", { exact: true })).toBeVisible();

    const creatorRow = member.getByRole("list", { name: "Group members" })
      .getByRole("listitem").filter({ hasText: "@equal-creator" });
    await creatorRow.getByRole("button", { name: "Remove member" }).click();
    await expect(member.getByText("Epoch 4", { exact: true })).toBeVisible();
    await expect(returning.getByText("Membership ended")).toBeVisible();
    await send(member, "After non-creator removal");
    await expect(newcomer.getByText("After non-creator removal", { exact: true })).toBeVisible();
    await expect(returning.getByText("After non-creator removal", { exact: true })).toHaveCount(0);
    const record = await storedRecord(newcomer, "group-chat-messages", "chat", newcomerId) as {
      groups: { id: string; roster: (string | null)[] }[];
    };
    expect(record.groups.find(({ id }) => id === groupId)?.roster).toEqual([null, memberId, newcomerId]);
    expect((await returning.request.get(group + "/epochs/4/messages")).status()).toBe(403);
  } finally {
    await Promise.all(contexts.map((context) => context.close()));
  }
});

test("browser group chat persists ratchets, reuses the encrypted outbox and excludes removed devices", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  const first = await browser.newContext({ baseURL });
  const second = await browser.newContext({ baseURL });
  try {
    const founderWrites = observeWrites(first);
    const memberWrites = observeWrites(second);
    // Isolate the explicit reload and sync from reconnect-triggered retries in either founder tab.
    await first.routeWebSocket("**/api/browser/live", () => {});
    const founder = await first.newPage();
    const member = await second.newPage();
    // This test controls exactly when the member reads duplicate archive records and a removal.
    await member.routeWebSocket("**/api/browser/live", () => {});
    const founderDevice = await authenticate(founder, "chat-pair", true);
    const device = await authenticate(member, "chat-peer", true);
    expect(founderDevice).not.toBe(device);
    // A signup rate-limit delay can outlast the first browser's test session.
    if ((await founder.request.get("/api/browser/session")).status() === 401) {
      expect(await authenticate(founder, "chat-pair")).toBe(founderDevice);
    }
    const founderCookie = (await first.cookies()).find(({ name }) => name === cookieName);
    const memberCookie = (await second.cookies()).find(({ name }) => name === cookieName);
    expect(founderCookie?.value).toBeDefined();
    expect(memberCookie?.value).toBeDefined();
    expect(founderCookie?.value).not.toBe(memberCookie?.value);
    for (const peer of [founder, member]) {
      const directory = await peer.request.get("/api/users");
      expect(directory.status()).toBe(200);
      expect(await directory.json()).toEqual(expect.arrayContaining([
        expect.objectContaining({ user_id: founderDevice }), expect.objectContaining({ user_id: device }),
      ]));
    }
    const founderIdentity = await storedRecord(founder, "group-chat-browser", "devices", "chat-pair") as { seed: Uint8Array };
    const memberIdentity = await storedRecord(member, "group-chat-browser", "devices", "chat-peer") as { seed: Uint8Array };
    expect(founderIdentity.seed).not.toEqual(memberIdentity.seed);
    const invitationKeys: Uint8Array[] = [];
    await second.route("**/api/invitations/*/decision", async (route) => {
      const invitation = new URL(route.request().url()).pathname.split("/").at(-2)!;
      const data = await storedRecord(member, "group-chat-messages", "chat", device) as {
        offers: Record<string, { init: Uint8Array; leaf: Uint8Array }>;
      };
      const offer = data.offers[invitation];
      expect(offer).toBeDefined();
      invitationKeys.push(offer!.init, offer!.leaf);
      await route.continue();
    });
    await joinPair(founder, member, "Encrypted test room");
    const groupId = await activeGroupId(founder);
    const uploads: { url: string; body: string | null }[] = [];
    await first.route("**/messages/*", async (route) => {
      if (route.request().method() !== "PUT") return route.continue();
      uploads.push({ url: route.request().url(), body: route.request().postData() });
      if (uploads.length !== 1) return route.continue();
      const persisted = await savedGroup(founder, founderDevice, groupId);
      expect(persisted.generation).toBe(1);
      expect(persisted.outbox).toEqual({
        id: new URL(route.request().url()).pathname.split("/").at(-1),
        packet: route.request().postDataJSON() as unknown,
      });
      const accepted = await route.fetch();
      expect(accepted.ok()).toBe(true);
      await route.abort();
    });
    await send(founder, "first encrypted message");
    await expect(founder.getByRole("alert")).toBeVisible();
    await founder.reload();
    await expect(founder.getByText("first encrypted message", { exact: true })).toBeVisible();
    expect(uploads).toHaveLength(2);
    expect(uploads[1]).toEqual(uploads[0]);
    expect(uploads[0]?.body).not.toContain("first encrypted message");
    expect(JSON.parse(uploads[0]!.body!)).toEqual({
      epoch: 1, encrypted_sender_data: expect.any(String), ciphertext: expect.any(String),
    });
    const transcriptPath = "/api/groups/" + groupId + "/messages";
    const firstArchived = await member.request.get(transcriptPath + "/1");
    expect(firstArchived.status()).toBe(200);
    expect(await firstArchived.json()).toEqual({
      ...JSON.parse(uploads[0]!.body!),
      group_id: groupId, transcript_index: 1, message_id: uploads[0]!.url.split("/").at(-1),
    });

    const follower = await first.newPage();
    await follower.goto("/");
    await expect(follower.getByText("first encrypted message", { exact: true })).toBeVisible();
    await Promise.all([send(founder, "first tab"), send(follower, "second tab")]);
    await expect(founder.getByLabel("Message", { exact: true })).toHaveValue("");
    await expect(follower.getByLabel("Message", { exact: true })).toHaveValue("");
    const transcript = "**/api/groups/" + groupId + "/epochs/1/messages";
    await member.route(transcript, async (route) => {
      const response = await route.fetch();
      const batch = await response.json() as { messages: unknown[] };
      await route.fulfill({ response, json: { ...batch, messages: [...batch.messages, ...batch.messages].reverse() } });
    });
    await member.reload();
    for (const value of ["first encrypted message", "first tab", "second tab"]) {
      await expect(member.getByText(value, { exact: true })).toHaveCount(1);
    }
    const replySent = member.waitForRequest((request) => request.method() === "PUT" && request.url().includes(transcriptPath + "/"));
    await send(member, "encrypted answer");
    await expect(member.getByText("encrypted answer", { exact: true })).toBeVisible();
    await sync(founder);
    await expect(founder.getByText("encrypted answer", { exact: true })).toBeVisible();
    const reply = await replySent;
    expect(reply.postData()).not.toContain("encrypted answer");
    expect(reply.postDataJSON()).toEqual({ epoch: 1, encrypted_sender_data: expect.any(String), ciphertext: expect.any(String) });
    const replyArchived = await founder.request.get(transcriptPath + "/4");
    expect(replyArchived.status()).toBe(200);
    expect(await replyArchived.json()).toEqual({
      ...reply.postDataJSON(), group_id: groupId, transcript_index: 4, message_id: reply.url().split("/").at(-1),
    });
    expectLocalSecrets([...founderWrites, ...memberWrites], [founderIdentity.seed, memberIdentity.seed, ...invitationKeys]);

    // Lose the response after the membership transition is committed in PostgreSQL.
    const publications: (string | null)[] = [];
    await first.route("**/api/groups/" + groupId + "/epochs/2", async (route) => {
      publications.push(route.request().postData());
      if (publications.length !== 1) return route.continue();
      const accepted = await route.fetch();
      expect(accepted.status()).toBe(200);
      await route.abort();
    });
    await founder.getByRole("button", { name: "Remove member" }).click();
    await expect(founder.getByRole("alert")).toBeVisible();
    await founder.reload();
    await expect(founder.getByText("Epoch 2", { exact: true })).toBeVisible();
    expect(publications).toEqual([publications[0], publications[0]]);
    const removal = await member.request.get("/api/membership-inbox");
    expect(await removal.json()).toMatchObject([{ kind: "removed", epoch: 2, payload: expect.any(String) }]);
    await send(founder, "after removal");
    await sync(member);
    await expect(member.getByText("Membership ended")).toBeVisible();
    await expect(member.getByText("encrypted answer", { exact: true })).toBeVisible();
    await expect(member.getByRole("textbox", { name: "Message" })).toBeDisabled();
    await expect(member.getByRole("button", { name: "Send", exact: true })).toBeDisabled();
    await expect(member.getByText("after removal", { exact: true })).toHaveCount(0);
    expect((await member.request.get("/api/groups/" + groupId + "/messages")).status()).toBe(403);
    expect((await member.request.get(transcriptPath + "/1")).status()).toBe(403);
    expect((await member.request.get("/api/groups/" + groupId + "/epochs/2/messages")).status()).toBe(403);
  } finally {
    await first.close();
    await second.close();
  }
});

test("an offline browser catches up through two rotations and resumes a saved acknowledgment", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(90_000);
  const first = await browser.newContext({ baseURL });
  const second = await browser.newContext({ baseURL });
  try {
    const founder = await first.newPage();
    const member = await second.newPage();
    await authenticate(founder, "offline-rotation", true);
    const device = await authenticate(member, "offline-rotation", false, founder);
    await joinPair(founder, member, "Offline test room");
    const group = "/api/groups/" + await activeGroupId(founder);
    await openPage(member, "Settings");
    await member.getByRole("button", { name: "Sign out" }).click();
    await expect(member.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
    await member.close();

    for (let index = 1; index <= 14; index++) {
      if (index === 8) {
        await openPage(founder, "Settings");
        const renewed = founder.waitForResponse((response) => response.url().endsWith("/api/browser/session/renew"));
        await founder.getByRole("button", { name: "Renew session" }).click();
        expect((await renewed).ok()).toBe(true);
        await openGroup(founder, "Offline test room");
      }
      const text = "offline message " + index;
      await send(founder, text);
      await expect(founder.getByText(text, { exact: true })).toBeVisible();
    }
    await expect(founder.getByText("Epoch 3", { exact: true })).toBeVisible();
    await send(founder, "live epoch");
    await expect(founder.getByText("live epoch", { exact: true })).toBeVisible();
    await founder.close();
    for (const epoch of [1, 2]) {
      const response = await first.request.get(group + "/epochs/" + epoch + "/messages");
      expect(response.status()).toBe(200);
      expect(await response.json()).toMatchObject({ accepted: 7, active_epoch: 3 });
    }

    const returning = await second.newPage();
    let firstAck: string | undefined;
    let forwardedAck: string | undefined;
    let retryStatus: number | undefined;
    let lostResponse = false;
    let held = true;
    await second.route("**/api/membership-inbox", async (route) => {
      const response = await route.fetch();
      const items = await response.json() as unknown[];
      await route.fulfill({ response, json: [...items, ...items].reverse() });
    });
    await second.route("**/api/membership-inbox/*/ack", async (route) => {
      const url = route.request().url();
      firstAck ??= url;
      if (held) {
        const persisted = await savedGroup(route.request().frame().page(), device, group.split("/").at(-1)!);
        expect(persisted.epoch).toBe(2);
        expect(persisted.pendingAcks).toContain(new URL(url).pathname.split("/").at(-2));
        return route.abort();
      }
      if (url === firstAck && !lostResponse) {
        const response = await route.fetch();
        if (response.status() === 204) forwardedAck = url;
        lostResponse = true;
        return route.abort();
      }
      if (url === firstAck) {
        const response = await route.fetch();
        retryStatus = response.status();
        return route.fulfill({ response });
      }
      return route.continue();
    });
    expect(await authenticate(returning, "offline-rotation")).toBe(device);
    await expect(returning.getByRole("alert")).toBeVisible();
    expect(firstAck).toBeDefined();
    expect((await first.request.get(group + "/epochs/1/messages")).status()).toBe(200);
    await returning.close();

    held = false;
    const resumed = await second.newPage();
    // Observe the lost acknowledgment response before a live hint can trigger another retry.
    await resumed.routeWebSocket("**/api/browser/live", () => {});
    await resumed.goto("/");
    await expect(resumed.getByRole("alert")).toBeVisible();
    expect(forwardedAck).toBe(firstAck);
    expect((await first.request.get(group + "/epochs/1/messages")).status()).toBe(410);
    expect((await first.request.get(group + "/epochs/2/messages")).status()).toBe(200);

    await sync(resumed);
    expect(retryStatus).toBe(204);
    await expect(resumed.getByText("Epoch 3", { exact: true })).toBeVisible();
    const history = resumed.getByRole("list", { name: "Messages" }).getByRole("listitem");
    await expect(history).toHaveCount(15);
    for (let index = 1; index <= 14; index++) {
      await expect(history.nth(index - 1).getByText("offline message " + index, { exact: true })).toBeVisible();
    }
    await expect(history.nth(14)).toContainText("live epoch");
    expect((await first.request.get(group + "/epochs/2/messages")).status()).toBe(410);

    await send(resumed, "returned device reply");
    await expect(resumed.getByText("returned device reply", { exact: true })).toBeVisible();
    const reopened = await first.newPage();
    await reopened.goto("/");
    await expect(reopened.getByText("returned device reply", { exact: true })).toBeVisible();
  } finally {
    await first.close();
    await second.close();
  }
});

test("revoking an offline device releases retention and the founder removes it on sync", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(60_000);
  const first = await browser.newContext({ baseURL });
  const second = await browser.newContext({ baseURL });
  try {
    const founder = await first.newPage();
    const member = await second.newPage();
    await authenticate(founder, "offline-revocation", true);
    const device = await authenticate(member, "offline-revocation", false, founder);
    await joinPair(founder, member, "Revocation test room");
    const group = "/api/groups/" + await activeGroupId(founder);
    await member.close();
    for (let index = 1; index <= 7; index++) {
      const text = "before revocation " + index;
      await send(founder, text);
      await expect(founder.getByText(text, { exact: true })).toBeVisible();
    }
    await expect(founder.getByText("Epoch 2", { exact: true })).toBeVisible();
    expect((await first.request.get(group + "/epochs/1/messages")).status()).toBe(200);

    await founder.reload();
    await openPage(founder, "Settings");
    const deviceRow = founder.getByRole("region", { name: "Devices" })
      .getByRole("listitem").filter({ hasText: device });
    await deviceRow.getByRole("button", { name: "Revoke", exact: true }).click();
    await expect(deviceRow.filter({ hasText: "Revoked" })).toBeVisible();
    expect((await first.request.get(group + "/epochs/1/messages")).status()).toBe(410);
    await sync(founder);
    await openGroup(founder, "Revocation test room");
    await expect(founder.getByText("Epoch 3", { exact: true })).toBeVisible();
    await expect(founder.getByRole("button", { name: "Remove device" })).toHaveCount(0);
    await send(founder, "after revocation");
    await expect(founder.getByText("after revocation", { exact: true })).toBeVisible();
    expect((await second.request.get("/api/membership-inbox")).status()).toBe(401);
  } finally {
    await first.close();
    await second.close();
  }
});

test("personal history retries encrypted uploads and restores both key versions after group pruning", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(90_000);
  const first = await browser.newContext({ baseURL });
  const second = await browser.newContext({ baseURL });
  const fresh = await browser.newContext({ baseURL });
  const moderatorContext = await browser.newContext({ baseURL });
  const passphrase = "separate test history passphrase";
  const account = "history-restore";
  const api = "/api/browser/history/" + account;
  const entries = async (page: Page) => {
    const response = await page.request.get(api + "/entries");
    expect(response.status()).toBe(200);
    return await response.json() as { key_version: number; ciphertext: string; message_id: string }[];
  };
  const saved = (page: Page) => page.getByRole("list", { name: "Saved messages" });
  async function unlock(page: Page) {
    await openSettings(page, "Recover history");
    await page.getByLabel("History passphrase").fill(passphrase);
    await page.getByRole("button", { name: "Unlock personal history" }).click();
    await expect(saved(page)).toBeAttached();
  }
  try {
    let founder = await first.newPage();
    const member = await second.newPage();
    const restored = await fresh.newPage();
    const moderator = await moderatorContext.newPage();
    await authenticate(moderator, "history-room-member", true);
    await authenticate(founder, account, true);
    await authenticate(member, account, false, founder);
    await pauseDeviceJoins(restored);
    await authenticate(restored, account, false, founder);
    await expect(restored.getByLabel("Personal history sync")).toHaveText("No personal history backup");
    await keepSession(moderator, "history-room-member");
    await joinPair(founder, member, "History test room");
    const group = "/api/groups/" + await activeGroupId(founder);
    await inviteAccount(founder, moderator);
    await openPage(moderator, "Inbox");
    await moderator.getByRole("button", { name: "Accept invitation" }).click();
    await expect(founder.getByText("Epoch 2", { exact: true })).toBeVisible();
    await expect(moderator.getByText("Epoch 2", { exact: true })).toBeVisible();
    await send(founder, "message saved while locked");
    await expect(founder.getByText("message saved while locked", { exact: true })).toBeVisible();
    expect(await entries(founder)).toEqual([]);
    await unlock(founder);
    await unlock(member);
    await expect(saved(founder).getByText("message saved while locked", { exact: true })).toBeVisible();
    await expect(member.getByText("History key version 1")).toBeVisible();

    const duplicates: string[] = [];
    await second.route("**" + api + "/entries/*", async (route) => {
      if (route.request().method() === "PUT") duplicates.push(route.request().url());
      await route.continue();
    });
    const uploads: { url: string; body: string | null }[] = [];
    let interrupt = true;
    await first.route("**" + api + "/entries/*", async (route) => {
      if (route.request().method() !== "PUT") return route.continue();
      uploads.push({ url: route.request().url(), body: route.request().postData() });
      if (uploads.length === 1) {
        const accepted = await route.fetch();
        expect(accepted.status()).toBe(204);
      }
      if (interrupt) return route.abort();
      return route.continue();
    });
    await openGroup(founder, "History test room");
    await send(founder, "first private history message");
    await openSettings(founder, "Recover history");
    await expect(founder.getByRole("region", { name: "Personal history" }).getByRole("alert")).toBeVisible();
    expect(uploads[0]?.body).not.toContain("first private history message");
    expect(uploads[0]?.body).not.toContain(passphrase);
    expect(await entries(founder)).toMatchObject([{ key_version: 1 }, { key_version: 1 }]);

    await founder.close();
    interrupt = false;
    founder = await first.newPage();
    await founder.goto("/");
    await unlock(founder);
    await expect(saved(founder).getByText("first private history message", { exact: true })).toBeVisible();
    expect(uploads.at(-1)).toEqual(uploads[0]);

    // The peer also receives and saves the message using the same account-scoped ID.
    await sync(member);
    await expect(saved(member).getByText("first private history message", { exact: true })).toHaveCount(1);
    expect(duplicates).toContain(uploads[0]?.url);
    expect(await entries(member)).toHaveLength(2);
    for (const page of [founder, member, moderator]) {
      await openSettings(page, "Manage devices");
      const renewed = page.waitForResponse((response) => response.url().endsWith("/api/browser/session/renew"));
      await page.getByRole("button", { name: "Renew session" }).click();
      expect((await renewed).ok()).toBe(true);
      await openSettings(page, "Recover history");
    }

    // The unlocked member cannot see the replacement backup until the founder is closed.
    await member.route("**" + api + "/backup", (route) => route.abort());
    const memberArchive = "**" + group + "/epochs/2/messages";
    await member.route(memberArchive, (route) => route.fulfill({
      status: 503, json: { detail: "Group archive temporarily unavailable" },
    }));
    await founder.getByRole("button", { name: "Rotate history key" }).click();
    await expect(founder.getByText("History key version 2")).toBeVisible();
    await openGroup(founder, "History test room");
    await send(founder, "second private history message");
    await openSettings(founder, "Recover history");
    await expect(saved(founder).getByText("second private history message", { exact: true })).toBeVisible();
    await openGroup(moderator, "History test room");
    await moderator.getByRole("button", { name: "Remove member" }).click();
    await expect(moderator.getByText("Epoch 3", { exact: true })).toBeVisible();
    await openGroup(founder, "History test room");
    await expect(founder.getByText("Membership ended")).toBeVisible();
    await founder.close();
    await expect(member.getByText("History key version 1")).toBeVisible();
    await member.unroute("**" + api + "/backup");

    await sync(member);
    await expect(member.getByRole("alert").filter({ hasText: "Group archive temporarily unavailable" })).toBeVisible();
    await expect(member.getByText("History key version 2")).toBeVisible();
    await expect(saved(member).getByText("second private history message", { exact: true })).toBeVisible();
    await member.unroute(memberArchive);
    await sync(member);
    await expect(member.getByRole("alert")).toHaveCount(0);
    await openGroup(member, "History test room");
    await expect(member.getByText("Membership ended")).toBeVisible();
    expect((await member.request.get(group + "/epochs/2/messages")).status()).toBe(410);
    const ciphertexts = await entries(member);
    expect(ciphertexts.map((entry) => entry.key_version)).toEqual([1, 1, 2]);
    expect(JSON.stringify(ciphertexts)).not.toContain("private history message");

    await keepSession(restored, account);
    await openSettings(restored, "Recover history");
    await restored.getByLabel("History passphrase").fill("incorrect history passphrase");
    await restored.getByRole("button", { name: "Unlock personal history" }).click();
    await expect(restored.getByText("Could not unlock the history backup with this passphrase.")).toBeVisible();
    await unlock(restored);
    await expect(saved(restored).getByRole("listitem")).toHaveCount(3);
    await expect(saved(restored).getByText("message saved while locked", { exact: true })).toBeVisible();
    await expect(saved(restored).getByText("first private history message", { exact: true })).toBeVisible();
    await expect(saved(restored).getByText("second private history message", { exact: true })).toBeVisible();
    await expect(restored.getByRole("list", { name: "Messages", exact: true })).toHaveCount(0);
  } finally {
    await first.close();
    await second.close();
    await fresh.close();
    await moderatorContext.close();
  }
});

test("authenticated WebSocket hints deliver without polling and reconcile after disconnect", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(75_000);
  const first = await browser.newContext({ baseURL });
  const second = await browser.newContext({ baseURL });
  const outside = await browser.newContext({ baseURL });
  try {
    const founder = await first.newPage();
    const member = await second.newPage();
    const outsider = await outside.newPage();
    await member.addInitScript(() => {
      // Disable the old five-second HTTP reconciliation path.
      window.setInterval = () => { throw new Error("Periodic polling is disabled in this test."); };
    });

    let paused = false;
    let duplicate = false;
    let connected = 0;
    let memberHints = 0;
    let outsideHints = 0;
    let blockedReconnects = 0;
    let drop: (() => Promise<void>) | undefined;
    let memberCloseCode: number | undefined;
    outsider.on("websocket", (socket) => {
      if (socket.url().endsWith("/api/browser/live")) {
        socket.on("framereceived", ({ payload }) => { if (payload === "sync") outsideHints++; });
      }
    });
    await member.routeWebSocket("**/api/browser/live", (socket) => {
      expect(socket.url()).toBe("wss://" + new URL(baseURL).host + "/api/browser/live");
      if (paused) {
        blockedReconnects++;
        void socket.close({ code: 1013 });
        return;
      }
      const upstream = socket.connectToServer();
      connected++;
      drop = async () => {
        await upstream.close({ code: 1000 });
        await socket.close({ code: 1012 });
      };
      upstream.onClose((code) => {
        memberCloseCode = code;
        void socket.close({ code: code ?? 1000 });
      });
      upstream.onMessage((message) => {
        socket.send(message);
        if (message === "sync") {
          memberHints++;
          if (duplicate) socket.send(message);
        }
      });
    });

    const anonymous = await outside.newPage();
    await anonymous.goto("/");
    expect(await anonymous.evaluate(() => new Promise<boolean>((resolve) => {
      const socket = new WebSocket(location.origin.replace(/^http/, "ws") + "/api/browser/live");
      socket.onopen = () => { socket.close(); resolve(true); };
      socket.onclose = () => resolve(false);
    }))).toBe(false);
    await anonymous.close();

    await authenticate(founder, "live-chat-pair", true);
    const device = await authenticate(member, "live-chat-pair", false, founder);
    await authenticate(outsider, "live-outsider", true);
    await expect.poll(() => outsideHints).toBeGreaterThan(0);
    const initialOutsideHints = outsideHints;
    await joinPair(founder, member, "Live test room");
    const group = "/api/groups/" + await activeGroupId(founder);
    const roster = founder.getByRole("list", { name: "Group members" });
    const ownRow = roster.getByRole("listitem");
    await expect(ownRow).toHaveCount(1);
    await expect(ownRow).toContainText("@live-chat-pair");
    await expect(ownRow.getByText("Online", { exact: true })).toBeVisible();
    expect((await outsider.request.get(group + "/roster")).status()).toBe(403);
    const beforeSend = memberHints;
    duplicate = true;
    await send(founder, "live without polling");
    const inbox = member.getByRole("list", { name: "Messages", exact: true });
    await expect(inbox.getByText("live without polling", { exact: true })).toHaveCount(1);
    expect(memberHints).toBeGreaterThan(beforeSend);
    expect(outsideHints).toBe(initialOutsideHints);
    expect((await outsider.request.get(group + "/messages")).status()).toBe(403);
    const signoutClosed = outsider.evaluate(() => new Promise<number>((resolve) => {
      const socket = new WebSocket(location.origin.replace(/^http/, "ws") + "/api/browser/live");
      socket.onclose = (event) => resolve(event.code);
    }));
    await expect.poll(() => outsideHints).toBeGreaterThan(initialOutsideHints);
    await openPage(outsider, "Settings");
    await outsider.getByRole("button", { name: "Sign out" }).click();
    expect(await signoutClosed).toBe(1008);

    paused = true;
    expect(drop).toBeDefined();
    await drop?.();
    await expect.poll(() => blockedReconnects).toBeGreaterThan(0);
    const peerOnline = async () => {
      const response = await founder.request.get(group + "/roster");
      const { members } = await response.json() as { members: { device_id: string; online: boolean }[] };
      return members.find(({ device_id }) => device_id === device)?.online;
    };
    await expect.poll(peerOnline).toBe(false);
    await expect(ownRow.getByText("Online", { exact: true })).toBeVisible();
    await send(founder, "missed while disconnected");
    await expect(founder.getByText("missed while disconnected", { exact: true })).toBeVisible();
    await expect(inbox.getByText("missed while disconnected", { exact: true })).toHaveCount(0);
    const priorConnections = connected;
    paused = false;
    await expect.poll(() => connected).toBeGreaterThan(priorConnections);
    await expect.poll(peerOnline).toBe(true);
    await expect(inbox.getByText("missed while disconnected", { exact: true })).toHaveCount(1);
    await expect(inbox.getByText("live without polling", { exact: true })).toHaveCount(1);

    await send(member, "reply after reconnect");
    await expect(founder.getByText("reply after reconnect", { exact: true })).toBeVisible();
    memberCloseCode = undefined;
    await founder.reload();
    await openPage(founder, "Settings");
    const row = founder.getByRole("region", { name: "Devices" }).getByRole("listitem").filter({ hasText: device });
    await row.getByRole("button", { name: "Revoke", exact: true }).click();
    await expect.poll(() => memberCloseCode).toBe(1008);
    await expect(member.getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
    await openGroup(founder, "Live test room");
    await expect(founder.getByText("Epoch 2", { exact: true })).toBeVisible();
    await expect.poll(peerOnline).toBeUndefined();
    await expect(ownRow).toHaveCount(1);
  } finally {
    await first.close();
    await second.close();
    await outside.close();
  }
});

test("restores both history key versions through trusted pairing and a saved recovery secret", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(75_000);
  const trustedContext = await browser.newContext({ baseURL });
  const pairingContext = await browser.newContext({ baseURL });
  const recoveryContext = await browser.newContext({ baseURL });
  const passphrase = "only the trusted browser enters this passphrase";
  const account = "pairing-history";
  const saved = (page: Page) => page.getByRole("list", { name: "Saved messages" });
  try {
    const trusted = await trustedContext.newPage();
    await authenticate(trusted, account, true);
    const paired = await pairingContext.newPage();
    const recovered = await recoveryContext.newPage();
    await pauseDeviceJoins(paired);
    await pauseDeviceJoins(recovered);
    await authenticate(paired, account, false, trusted);
    await authenticate(recovered, account, false, trusted);
    await expect(paired.getByLabel("Personal history sync")).toHaveText("No personal history backup");
    await expect(recovered.getByLabel("Personal history sync")).toHaveText("No personal history backup");
    await openSettings(trusted, "Recover history");
    await trusted.getByLabel("History passphrase").fill(passphrase);
    await trusted.getByRole("button", { name: "Unlock personal history" }).click();
    await expect(trusted.getByText("History key version 1")).toBeVisible();
    await trusted.getByRole("button", { name: "Show recovery secret" }).click();
    const secret = await trusted.getByLabel("Saved recovery secret").inputValue();
    expect(secret).toMatch(/^ghr1\.[A-Za-z0-9_-]{43}$/);
    await createGroup(trusted, "Pairing history room");
    await send(trusted, "history under original key");
    await openSettings(trusted, "Recover history");
    await expect(saved(trusted).getByText("history under original key", { exact: true })).toBeVisible();
    await trusted.getByRole("button", { name: "Rotate history key" }).click();
    await expect(trusted.getByText("History key version 2")).toBeVisible();
    await openGroup(trusted, "Pairing history room");
    await send(trusted, "history under rotated key");
    await openSettings(trusted, "Recover history");
    await expect(saved(trusted).getByText("history under rotated key", { exact: true })).toBeVisible();

    await keepSession(paired, account);
    await openSettings(paired, "Recover history");
    const requestPairing = paired.getByRole("button", { name: "Request history pairing" });
    const pairingCode = paired.getByLabel("New browser pairing code");
    await requestPairing.click();
    const cancelled = await pairingCode.inputValue();
    await openSettings(paired, "Manage devices");
    await expect(pairingCode).toBeHidden();
    await openSettings(paired, "Recover history");
    await expect(pairingCode).toHaveValue(cancelled);
    await paired.getByRole("button", { name: "Cancel history pairing" }).click();
    await expect(pairingCode).toHaveCount(0);
    await expect(saved(paired)).toHaveCount(0);
    await requestPairing.click();
    const code = await pairingCode.inputValue();
    expect(code).not.toBe(cancelled);
    expect(code).toMatch(/^[a-f0-9-]{36}\.[a-f0-9]{32}$/);
    const entered = trusted.getByLabel("Pairing code from new browser");
    const verify = trusted.getByRole("button", { name: "Verify pairing code" });
    const approve = trusted.getByRole("button", { name: "Approve history pairing" });
    await entered.fill(code.slice(0, -1) + (code.endsWith("a") ? "b" : "a"));
    await verify.click();
    await expect(trusted.getByText("History pairing code does not match.")).toBeVisible();
    await expect(approve).toHaveCount(0);

    const frames: string[] = [];
    trusted.on("websocket", (socket) => {
      if (socket.url().includes("/history-pairing/")) {
        const id = code.split(".")[0];
        expect(socket.url()).toBe("wss://" + new URL(baseURL).host + "/api/browser/history-pairing/" + id + "/relay");
        socket.on("framesent", ({ payload }) => { if (typeof payload === "string") frames.push(payload); });
      }
    });
    await entered.fill(code);
    await verify.click();
    await expect(approve).toBeEnabled();
    await expect(saved(paired)).toHaveCount(0);
    await approve.click();
    await expect(paired.getByText("History key version 2")).toBeVisible();
    await expect(saved(paired).getByText("history under original key", { exact: true })).toBeVisible();
    await expect(saved(paired).getByText("history under rotated key", { exact: true })).toBeVisible();
    await expect(paired.getByRole("list", { name: "Messages", exact: true })).toHaveCount(0);
    expect(frames).toHaveLength(1);
    expect(JSON.parse(frames[0]!)).toEqual({ public_key: expect.any(String), ciphertext: expect.any(String) });
    expect(frames[0]).not.toContain(secret);
    expect(frames[0]).not.toContain(passphrase);

    await paired.close();
    await keepSession(recovered, account);
    await trusted.close();
    await openSettings(recovered, "Recover history");
    const recovery = recovered.getByLabel("Recovery secret", { exact: true });
    await recovery.fill("ghr1." + "A".repeat(43));
    await recovered.getByRole("button", { name: "Restore with recovery secret" }).click();
    await expect(recovered.getByText("Could not unlock the history backup with this recovery secret.")).toBeVisible();
    await recovery.fill(secret);
    await recovered.getByRole("button", { name: "Restore with recovery secret" }).click();
    await expect(recovered.getByText("History key version 2")).toBeVisible();
    await expect(saved(recovered).getByText("history under original key", { exact: true })).toBeVisible();
    await expect(saved(recovered).getByText("history under rotated key", { exact: true })).toBeVisible();
    await expect(recovered.getByRole("list", { name: "Messages", exact: true })).toHaveCount(0);
  } finally {
    await trustedContext.close();
    await pairingContext.close();
    await recoveryContext.close();
  }
});

test("group creation and invitation acceptance recover their saved state after lost responses", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  const founderContext = await browser.newContext({ baseURL });
  const memberContext = await browser.newContext({ baseURL });
  try {
    await founderContext.routeWebSocket("**/api/browser/live", () => {});
    await memberContext.routeWebSocket("**/api/browser/live", () => {});
    const founder = await founderContext.newPage();
    const member = await memberContext.newPage();
    const founderId = await authenticate(founder, "startup-recovery", true);
    const memberId = await authenticate(member, "startup-recovery-peer", true);
    // The second signup can wait out the shared rate limit longer than the founder's session lasts.
    const renewal = await founder.request.post("/api/browser/session/renew", {
      headers: { Origin: baseURL, "X-Chat-CSRF": "1" },
    });
    if (renewal.status() === 401) {
      expect(await authenticate(founder, "startup-recovery")).toBe(founderId);
    } else {
      expect(renewal.status()).toBe(200);
    }
    const registrations: { url: string; body: string | null }[] = [];
    await founder.route(/\/api\/groups\/[0-9a-f-]+$/, async (route) => {
      const request = route.request();
      if (request.method() !== "PUT") return route.continue();
      registrations.push({ url: request.url(), body: request.postData() });
      const id = request.url().split("/").at(-1)!;
      const persisted = await storedRecord(founder, "group-chat-messages", "chat", founderId) as {
        groups: { id: string; registered: boolean; roster: string[]; state: { epoch: number } }[];
      };
      expect(persisted.groups).toHaveLength(1);
      expect(persisted.groups[0]).toMatchObject({ id, registered: false, roster: [founderId], state: { epoch: 0 } });
      if (registrations.length === 1) {
        expect((await route.fetch()).ok()).toBe(true);
        return route.abort();
      }
      return route.continue();
    });

    await createGroup(founder, "Persistent setup");
    await expect(founder.getByRole("alert")).toBeVisible();
    await founder.reload();
    await expect(founder.getByText("Epoch 0", { exact: true })).toBeVisible();
    expect(registrations).toEqual([registrations[0], registrations[0]]);

    await inviteAccount(founder, member);
    await sync(member);
    const offers: { id: string; body: string | null; init: Uint8Array; leaf: Uint8Array }[] = [];
    await member.route("**/api/invitations/*/decision", async (route) => {
      const request = route.request();
      const id = request.url().split("/").at(-2)!;
      const persisted = await storedRecord(member, "group-chat-messages", "chat", memberId) as {
        groups: unknown[];
        offers: Record<string, { init: Uint8Array; leaf: Uint8Array }>;
      };
      expect(persisted.groups).toHaveLength(0);
      const offer = persisted.offers[id];
      expect(offer).toBeDefined();
      offers.push({ id, body: request.postData(), init: offer!.init, leaf: offer!.leaf });
      if (offers.length === 2) expect((await route.fetch()).ok()).toBe(true);
      await route.abort();
    });
    await openPage(member, "Inbox");
    await member.getByRole("button", { name: "Accept invitation" }).click();
    await expect(member.getByRole("alert")).toBeVisible();
    await member.reload();
    await openPage(member, "Inbox");
    await member.getByRole("button", { name: "Accept invitation" }).click();
    await expect(member.getByRole("alert")).toBeVisible();
    expect(offers).toEqual([offers[0], offers[0]]);
    await expect(groups(member).getByRole("button")).toHaveCount(0);
    await sync(founder);
    await openGroup(founder, "Persistent setup");
    await expect(founder.getByText("Epoch 1", { exact: true })).toBeVisible();
    await member.reload();
    await expect(member.getByText("Epoch 1", { exact: true })).toBeVisible();
    expect(await activeGroupId(member)).toBe(
      await activeGroupId(founder),
    );
  } finally {
    await founderContext.close();
    await memberContext.close();
  }
});

test("recovers a send rejected at the rotation boundary exactly once", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(60_000);
  const founderContext = await browser.newContext({ baseURL });
  const memberContext = await browser.newContext({ baseURL });
  try {
    await memberContext.routeWebSocket("**/api/browser/live", () => {});
    const founder = await founderContext.newPage();
    const member = await memberContext.newPage();
    await authenticate(founder, "boundary-recovery", true);
    const memberId = await authenticate(member, "boundary-recovery", false, founder);
    await joinPair(founder, member, "Boundary recovery");
    const groupId = await activeGroupId(founder);
    const path = "/api/groups/" + groupId + "/messages";
    for (let index = 1; index <= 6; index++) {
      await send(founder, "before boundary " + index);
      await expect(founder.getByText("before boundary " + index, { exact: true })).toBeVisible();
    }

    const uploads: { id: string; packet: unknown }[] = [];
    await memberContext.route("**" + path + "/*", async (route) => {
      const request = route.request();
      if (request.method() !== "PUT") return route.continue();
      uploads.push({ id: request.url().split("/").at(-1)!, packet: request.postDataJSON() as unknown });
      if (uploads.length === 1) {
        await send(founder, "last slot");
        await expect(founder.getByText("Epoch 2", { exact: true })).toBeVisible();
        const response = await route.fetch();
        expect(response.status()).toBe(409);
        expect(response.headers()["x-archive-rejection"]).toBe("epoch-closed");
        return route.fulfill({ response });
      }
      if (uploads.length === 2) {
        const response = await route.fetch();
        expect(response.ok()).toBe(true);
        const receipt = await response.json() as object;
        return route.fulfill({ response, json: { ...receipt, message_id: uploads[0]!.id } });
      }
      return route.continue();
    });

    await send(member, "recover this message");
    await expect(member.getByRole("alert")).toContainText("The epoch stopped accepting messages");
    await expect(member.getByRole("button", { name: "Recover send" })).toHaveCount(0);
    await member.reload();
    await expect(member.getByText("Epoch 2", { exact: true })).toBeVisible();
    const secondTab = await memberContext.newPage();
    await secondTab.goto("/");
    const recover = (page: Page) => page.getByRole("button", { name: "Recover send" });
    await expect(recover(secondTab)).toBeEnabled();
    await recover(member).click();
    await expect(member.getByRole("alert")).toContainText("The message receipt did not match the saved send.");
    expect((await savedGroup(member, memberId, groupId)).outbox).toEqual(uploads[1]);
    expect(uploads[1]!.id).not.toBe(uploads[0]!.id);
    expect(uploads[0]!.packet).toMatchObject({ epoch: 1 });
    expect(uploads[1]!.packet).toMatchObject({ epoch: 2 });

    await recover(secondTab).click();
    await expect.poll(() => uploads.length).toBe(3);
    expect(uploads[2]).toEqual(uploads[1]);
    await expect(recover(secondTab)).toHaveCount(0);
    await expect(secondTab.getByText("recover this message", { exact: true })).toHaveCount(1);
    await expect(founder.getByText("recover this message", { exact: true })).toHaveCount(1);
    const transcript = await founder.request.get(path + "/8");
    expect(transcript.status()).toBe(200);
    expect(await transcript.json()).toMatchObject({ message_id: uploads[1]!.id, transcript_index: 8, epoch: 2 });
  } finally {
    await founderContext.close();
    await memberContext.close();
  }
});

test("account groups wait for browser approval and a verified Welcome before enabling chat", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(85_000);
  const [issuerContext, approvedContext, joiningContext] = await Promise.all(
    [0, 1, 2].map(() => browser.newContext({ baseURL })),
  ) as [BrowserContext, BrowserContext, BrowserContext];
  const requestGate = hold();
  const room = "Shared across approved browsers";
  const account = "enrollment-peer";
  const issuerAccount = "enrollment-issuer";
  const older = "Backed up before this browser joined";
  const passphrase = "test-only history enrollment passphrase";
  const headers = { Origin: baseURL, "X-Chat-CSRF": "1" };

  try {
    const issuer = await issuerContext.newPage();
    const approved = await approvedContext.newPage();
    const joining = await joiningContext.newPage();
    const issuerId = await authenticate(issuer, issuerAccount, true);
    await authenticate(approved, account, true);
    if ((await issuer.request.post("/api/browser/session/renew", { headers })).status() === 401) {
      expect(await authenticate(issuer, issuerAccount)).toBe(issuerId);
    }
    await joinPair(issuer, approved, room);
    const groupId = await activeGroupId(issuer);
    const groupPath = "/api/groups/" + groupId;
    await openSettings(approved, "Recover history");
    await approved.getByLabel("History passphrase").fill(passphrase);
    await approved.getByRole("button", { name: "Unlock personal history" }).click();
    await expect(approved.getByText("History key version 1", { exact: true })).toBeVisible();
    await send(issuer, older);
    await expect(approved.getByRole("list", { name: "Saved messages" })).toContainText(older);
    await expect.poll(async () => {
      const entries = await approved.request.get("/api/browser/history/" + account + "/entries");
      return (await entries.json() as unknown[]).length;
    }).toBe(1);
    await issuer.close();

    await submitCredentials(joining, account);
    await expect(joining.getByRole("heading", { name: /^Check / })).toBeVisible();
    await expect(groups(joining)).toHaveCount(0);
    expect((await joining.request.get("/api/groups")).status()).toBe(403);
    expect((await joining.request.get("/api/membership-inbox")).status()).toBe(401);
    expect((await joining.request.get(groupPath + "/roster")).status()).toBe(401);
    expect((await joining.request.get(groupPath + "/epochs/1/messages")).status()).toBe(401);
    expect((await joining.request.put(groupPath + "/messages/" + randomUUID(), {
      headers, data: { epoch: 1, ciphertext: "YQ==", encrypted_sender_data: "Yg==" },
    })).status()).toBe(401);
    expect((await joining.request.get("/api/browser/history/" + account + "/backup")).status()).toBe(403);

    const sentJoin = hold();
    const queued = hold();
    const requestBodies: string[] = [];
    const joinRoute = "**" + groupPath + "/device-joins";
    let joiningId: string;
    await joiningContext.route(joinRoute, async (route) => {
      if (requestBodies.length > 0) return route.abort();
      requestBodies.push(route.request().postData() ?? "");
      sentJoin.release();
      await requestGate.untilReleased;
      const response = await route.fetch();
      expect(response.status()).toBe(200);
      expect(await response.json()).toMatchObject({ group_id: groupId, device_id: joiningId, joined_epoch: null });
      await route.abort();
      queued.release();
    });
    await keepSession(approved, account);
    await approveSignIn(approved, joining, passphrase);
    joiningId = await signedInDevice(joining, account);
    await sentJoin.untilReleased;
    await approved.close();
    requestGate.release();
    await queued.untilReleased;
    await openGroup(joining, room);
    await expect(joining.getByRole("region", { name: "Group participation" })).toContainText("Joining…");
    await expect(joining.getByLabel("Personal history sync")).toHaveText("Personal history synced");

    await joiningContext.unroute(joinRoute);
    const retried = joining.waitForRequest((request) => request.url().endsWith(groupPath + "/device-joins")
      && request.method() === "POST");
    await joining.reload();
    expect((await retried).postData()).toBe(requestBodies[0]);
    await openGroup(joining, room);
    await expect(joining.getByRole("region", { name: "Group participation" })).toContainText("Joining…");
    expect(await (await joining.request.get("/api/membership-inbox")).json()).toEqual([]);

    const inbox = "**/api/membership-inbox";
    await joiningContext.route(inbox, (route) => route.fulfill({ json: [] }));
    const returning = await issuerContext.newPage();
    await returning.goto("/");
    if ((await returning.request.get("/api/browser/session")).status() === 401) {
      expect(await authenticate(returning, issuerAccount)).toBe(issuerId);
    }
    await expect.poll(async () => {
      const response = await joining.request.get("/api/groups");
      const rows = await response.json() as { group_id: string; participation: string }[];
      return rows.find((row) => row.group_id === groupId)?.participation;
    }).toBe("enrolled");
    await expect(joining.getByRole("region", { name: "Group participation" })).toContainText("Joining…");
    await expect(joining.getByRole("textbox", { name: "Message" })).toHaveCount(0);

    await joiningContext.unroute(inbox);
    await sync(joining);
    await expect(joining.getByText("Epoch 2", { exact: true })).toBeVisible();
    await expect(joining.getByRole("textbox", { name: "Message" })).toBeEnabled();
    expect((await joining.request.get(groupPath + "/epochs/1/messages")).status()).toBe(403);
    await openGroup(returning, room);
    await send(joining, "Sent by the newly enrolled browser");
    await expect(returning.getByText("Sent by the newly enrolled browser", { exact: true })).toBeVisible();
    await send(returning, "Received after enrollment");
    await expect(joining.getByRole("list", { name: "Messages", exact: true })
      .getByText("Received after enrollment", { exact: true })).toBeVisible();
    await expect(joining.getByRole("list", { name: "Messages" })).toContainText(older);
    await expect(joining.getByRole("list", { name: "Messages" }).getByRole("listitem")
      .filter({ hasText: older }).locator("strong")).toHaveText(issuerAccount);
    expect((await joining.request.get(groupPath + "/epochs/1/messages")).status()).toBe(403);
  } finally {
    requestGate.release();
    await Promise.all([issuerContext.close(), approvedContext.close(), joiningContext.close()]);
  }
});

test("root approval restores history after a browser restart and merges it with live messages", async ({ browser, baseURL }, testInfo) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(75_000);
  const profileDir = await mkdtemp(join(tmpdir(), "group-chat-root-browser-"));
  const launch = () => browser.browserType().launchPersistentContext(profileDir, {
    ...testInfo.project.use.launchOptions, baseURL,
  });
  let ownerContext = await launch();
  const joiningContext = await browser.newContext({ baseURL });
  const restoreStarted = hold();
  const allowRestore = hold();
  const account = "conversation-history";
  const room = "Recovered conversation";
  const otherRoom = "Unjoined conversation";
  const first = "First message from before enrollment";
  const second = "Second message from before enrollment";
  const unrelated = "Message from the other conversation";
  const shared = "Message also received live";
  const passphrase = "conversation test history passphrase";
  const transferPath = "**/api/browser/login-history";
  const saved = (page: Page) => page.getByRole("list", { name: "Saved messages", exact: true });
  const rows = (page: Page) => page.getByRole("list", { name: "Messages", exact: true }).locator("li p");

  try {
    let owner = await ownerContext.newPage();
    const joining = await joiningContext.newPage();
    await authenticate(owner, account, true);
    await openSettings(owner, "Recover history");
    await owner.getByLabel("History passphrase").fill(passphrase);
    await owner.getByRole("button", { name: "Unlock personal history" }).click();
    await expect(owner.getByText("History key version 1")).toBeVisible();
    await owner.getByRole("button", { name: "Show recovery secret" }).click();
    const secret = await owner.getByLabel("Saved recovery secret").inputValue();

    await createGroup(owner, room);
    await expect(activeGroup(owner)).toHaveText(room);
    await expect(owner.getByText("Epoch 0", { exact: true })).toBeVisible();
    const groupId = await activeGroupId(owner);
    const groupPath = "/api/groups/" + groupId;
    await send(owner, first);
    await expect(rows(owner)).toHaveText([first]);
    await send(owner, second);
    await expect(rows(owner)).toHaveText([first, second]);
    await createGroup(owner, otherRoom);
    await expect(activeGroup(owner)).toHaveText(otherRoom);
    const otherPath = "/api/groups/" + await activeGroupId(owner);
    await send(owner, unrelated);
    await openSettings(owner, "Recover history");
    for (const text of [first, second, unrelated]) {
      await expect(saved(owner).getByText(text, { exact: true })).toBeVisible();
    }
    const setup = owner.getByRole("region", { name: "Automatic history transfer" });
    await setup.getByLabel("History backup passphrase").fill("incorrect history backup passphrase");
    await setup.getByRole("button", { name: "Enable automatic history transfer" }).click();
    await expect(setup.getByRole("alert")).toContainText("Could not unlock the history backup");
    await setup.getByLabel("History backup passphrase").fill(passphrase);
    await setup.getByRole("button", { name: "Enable automatic history transfer" }).click();
    await expect(setup).toContainText("Automatic history transfer is set up on this browser.");
    expect(await owner.evaluate(() => JSON.stringify(localStorage))).not.toContain(secret);
    expect(await owner.evaluate(() => JSON.stringify(localStorage))).not.toContain(passphrase);
    await ownerContext.close();
    ownerContext = await launch();
    owner = await ownerContext.newPage();
    await owner.goto("/");
    await keepSession(owner, account);

    // Keep the other group awaiting enrollment while the normal join completes for this room.
    await joiningContext.route("**" + otherPath + "/device-joins", (route) => route.fulfill({ status: 503 }));
    await joiningContext.route(transferPath, (route) => route.abort());
    const decision = owner.waitForRequest((request) => request.url().includes("/login-requests/") && request.method() === "PUT");
    const joiningId = await authenticate(joining, account, false, owner);
    const wire = (await decision).postData() ?? "";
    expect(wire).not.toContain(secret);
    expect(wire).not.toContain(passphrase);
    await expect(joining.getByLabel("Personal history sync")).toContainText("Retrying");
    await openGroup(joining, room);
    await openGroup(owner, room);
    await expect(joining.getByText("Epoch 1", { exact: true })).toBeVisible();
    await expect(joining.getByRole("textbox", { name: "Message" })).toBeEnabled();
    await expect(rows(joining)).toHaveCount(0);
    expect((await joining.request.get(groupPath + "/epochs/0/messages")).status()).toBe(403);
    expect((await joining.request.get(otherPath + "/roster")).status()).toBe(403);

    await send(owner, shared);
    await expect(rows(joining)).toHaveText([shared]);

    await joiningContext.route("**/api/browser/history/" + account + "/entries?after=0", async (route) => {
      restoreStarted.release();
      await allowRestore.untilReleased;
      await route.continue();
    }, { times: 1 });
    await joiningContext.unroute(transferPath);
    await joining.reload();
    await restoreStarted.untilReleased;
    await openGroup(joining, room);
    await expect(rows(joining)).toHaveText([shared]);
    allowRestore.release();
    await expect(rows(joining)).toHaveText([first, second, shared]);
    await expect(joining.getByLabel("Personal history sync")).toHaveText("Personal history synced");
    await expect(joining.getByRole("list", { name: "Messages", exact: true }).locator("li strong"))
      .toHaveText([account, account, account]);

    const transcript = await joining.request.get(groupPath + "/messages");
    expect(transcript.ok()).toBe(true);
    expect(await transcript.json()).toMatchObject([{ transcript_index: 3, epoch: 1 }]);
    expect((await joining.request.get(groupPath + "/epochs/0/messages")).status()).toBe(403);
    expect((await joining.request.get(otherPath + "/roster")).status()).toBe(403);
    const data = await storedRecord(joining, "group-chat-messages", "chat", joiningId);
    expect(data).toMatchObject({
      groups: [{ id: groupId, joinedEpoch: 1, outbox: null, history: [{ text: shared, epoch: 1, index: 3 }] }],
    });

    await openGroup(joining, otherRoom);
    await expect(joining.getByRole("region", { name: "Group participation" })).toHaveText("Joining…");
    await expect(joining.getByRole("list", { name: "Messages", exact: true })).toHaveCount(0);
    await expect(joining.getByRole("textbox", { name: "Message" })).toHaveCount(0);
    await openSettings(joining, "Recover history");
    for (const text of [first, second, unrelated, shared]) {
      await expect(saved(joining).getByText(text, { exact: true })).toBeVisible();
    }
    await joining.reload();
    await openGroup(joining, room);
    await expect(rows(joining)).toHaveText([first, second, shared]);
    await expect(joining.getByLabel("Personal history sync")).toHaveText("Personal history synced");
  } finally {
    allowRestore.release();
    await Promise.all([ownerContext.close(), joiningContext.close()]);
    await rm(profileDir, { recursive: true, force: true });
  }
});

test("revoking a browser cancels its queued device join and approved history delivery", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(60_000);
  const ownerContext = await browser.newContext({ baseURL });
  const joiningContext = await browser.newContext({ baseURL });
  const room = "Queued join cancellation";
  try {
    const owner = await ownerContext.newPage();
    const joining = await joiningContext.newPage();
    const account = "enrollment-cancellation";
    const passphrase = "history before browser revocation";
    await authenticate(owner, account, true);
    await openSettings(owner, "Recover history");
    await owner.getByLabel("History passphrase").fill(passphrase);
    await owner.getByRole("button", { name: "Unlock personal history" }).click();
    await expect(owner.getByText("History key version 1")).toBeVisible();
    await createGroup(owner, room);
    const groupPath = "/api/groups/" + await activeGroupId(owner);
    const joinPath = groupPath + "/device-joins";
    await owner.route("**" + joinPath, (route) => route.fulfill({ json: [] }));
    await joining.route("**/api/browser/login-history", (route) => route.abort());
    const submitted = joining.waitForResponse((response) => response.url().endsWith(joinPath)
      && response.request().method() === "POST" && response.ok());
    await submitCredentials(joining, account);
    await keepSession(owner, account);
    await approveSignIn(owner, joining, passphrase);
    const joiningId = await signedInDevice(joining, account);
    await submitted;
    expect((await joining.request.get("/api/browser/login-history")).status()).toBe(200);
    await openGroup(joining, room);
    await expect(joining.getByRole("region", { name: "Group participation" })).toContainText("Joining…");
    expect(await (await owner.request.get(joinPath)).json()).toMatchObject([{ device_id: joiningId }]);
    await openSettings(owner, "Manage devices");
    await deviceRow(owner, joiningId).getByRole("button", { name: "Revoke", exact: true }).click();
    await expect(deviceRow(owner, joiningId)).toContainText("Revoked");
    expect(await (await owner.request.get(joinPath)).json()).toEqual([]);
    expect((await joining.request.get("/api/membership-inbox")).status()).toBe(401);
    expect((await joining.request.get("/api/browser/login-history")).status()).toBe(401);
    await expect(joining.getByRole("button", { name: "Sign in", exact: true })).toBeEnabled();
    await openGroup(owner, room);
    await send(owner, "The approved browser still has access");
    await expect(owner.getByRole("list", { name: "Messages", exact: true })
      .getByText("The approved browser still has access", { exact: true })).toBeVisible();
  } finally {
    await Promise.all([ownerContext.close(), joiningContext.close()]);
  }
});

test("the browser rejects an approved history envelope for a different key or request", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  const rootContext = await browser.newContext({ baseURL });
  const recipientContext = await browser.newContext({ baseURL });
  const path = "/api/browser/login-history";
  const account = "history-envelope-binding";
  const passphrase = "protected history envelope passphrase";
  try {
    const root = await rootContext.newPage();
    const recipient = await recipientContext.newPage();
    await authenticate(root, account, true);
    await openSettings(root, "Recover history");
    await root.getByLabel("History passphrase").fill(passphrase);
    await root.getByRole("button", { name: "Unlock personal history" }).click();
    await expect(root.getByText("History key version 1")).toBeVisible();
    let tamper: "key" | "request" | "none" = "key";
    await recipient.route("**" + path, async (route) => {
      const response = await route.fetch();
      const transfer = await response.json() as {
        request_id: string; recipient_key: string; envelope: { public_key: string; ciphertext: string };
      };
      if (tamper === "key") transfer.recipient_key = transfer.envelope.public_key;
      if (tamper === "request") transfer.request_id = randomUUID();
      await route.fulfill({ response, json: transfer });
    });
    await submitCredentials(recipient, account);
    await keepSession(root, account);
    await approveSignIn(root, recipient, passphrase);
    await signedInDevice(recipient, account);
    const status = recipient.getByLabel("Personal history sync");
    await expect(status).toContainText("Personal history sync failed");
    const transfer = await (await recipient.request.get(path)).text();
    expect(transfer).toContain("ciphertext");
    tamper = "request";
    await recipient.reload();
    await expect(status).toContainText("Personal history sync failed");
    expect(await (await recipient.request.get(path)).text()).toBe(transfer);
    tamper = "none";
    await recipient.reload();
    await expect(status).toHaveText("Personal history synced");
    expect(await (await recipient.request.get(path)).json()).toBeNull();
  } finally {
    await Promise.all([rootContext.close(), recipientContext.close()]);
  }
});

test("account members share presence and sender labels and are removed together", async ({ browser, baseURL }) => {
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(90_000);
  const contexts = await Promise.all(Array.from({ length: 6 }, () => browser.newContext({ baseURL })));
  const [owner, peer, sibling, pending, remaining, outsider] = await Promise.all(
    contexts.map((context) => context.newPage()),
  ) as [Page, Page, Page, Page, Page, Page];
  const room = "Account roster";
  const peerName = "roster-account-peer";
  const remainingName = "roster-account-friend";
  try {
    await authenticate(owner, "roster-account-owner", true);
    await authenticate(peer, peerName, true);
    await authenticate(remaining, remainingName, true);
    const outsideDevice = await authenticate(outsider, "roster-account-outsider", true);
    await keepSession(owner, "roster-account-owner");
    await keepSession(peer, peerName);
    await keepSession(remaining, remainingName);
    const outsideAccount = (await browserIdentity(outsider)).account_id;
    await befriend(owner, peer);
    await befriend(owner, remaining);
    await createGroup(owner, room);
    await expect(activeGroup(owner)).toHaveText(room);
    const id = await activeGroupId(owner);
    const path = "/api/groups/" + id;
    const dropdown = owner.getByLabel("Friend to invite");
    const options = dropdown.getByRole("option");
    await expect(options).toHaveText(["Select a friend", remainingName, peerName]);
    for (const pendingRequest of [false, true]) {
      if (pendingRequest) await requestFriend(owner, outsideAccount);
      const endpoint = path + "/invitations";
      for (const [url, data] of [
        [endpoint, { invitee_account_id: outsideAccount }],
        [endpoint, { invitee_user_id: outsideDevice }],
        [endpoint + "/friends/" + outsideAccount, undefined],
      ] as const) {
        const rejected = await owner.request.post(url, { headers: writeHeaders(owner), data });
        expect(rejected.status()).toBe(403);
      }
    }

    async function inviteAndAccept(invitee: Page, epoch: number) {
      await inviteAccount(owner, invitee, true);
      await expect(options).toHaveCount(3 - epoch);
      await openPage(invitee, "Inbox");
      await invitee.getByRole("button", { name: "Accept invitation" }).click();
      await expect(owner.getByText("Epoch " + epoch, { exact: true })).toBeVisible();
      await expect(invitee.getByText("Epoch " + epoch, { exact: true })).toBeVisible();
    }
    await inviteAndAccept(peer, 1);
    await inviteAndAccept(remaining, 2);
    await expect(options).toHaveText(["Select a friend"]);

    await authenticate(sibling, peerName, false, peer);
    await openGroup(peer, room);
    await expect(sibling.getByText("Epoch 3", { exact: true })).toBeVisible();
    await expect(owner.getByText("Epoch 3", { exact: true })).toBeVisible();

    const panel = owner.getByRole("region", { name: "Members" });
    const roster = panel.getByRole("list", { name: "Group members" });
    const peerRow = roster.getByRole("listitem").filter({ hasText: "@" + peerName });
    await expect(peerRow).toHaveCount(1);
    await expect(peerRow.getByText("Online", { exact: true })).toBeVisible();
    await expect(roster.getByRole("listitem")).toHaveCount(3);
    await expect(panel.locator(".people-state")).toHaveText("3");
    await send(peer, "From the first enrolled browser");
    await send(sibling, "From the second enrolled browser");
    const messages = owner.getByRole("list", { name: "Messages" });
    const senderLabel = (text: string) => messages.getByRole("listitem").filter({ hasText: text }).locator("strong");
    await expect(senderLabel("From the first enrolled browser")).toHaveText(peerName);
    await expect(senderLabel("From the second enrolled browser")).toHaveText(peerName);

    const joinsPath = path + "/device-joins";
    for (const page of [owner, peer, sibling, remaining]) {
      await page.route("**" + joinsPath, (route) => route.fulfill({ json: [] }));
    }
    const queued = pending.waitForResponse((response) => response.url().endsWith(joinsPath)
      && response.request().method() === "POST" && response.ok());
    const pendingId = await authenticate(pending, peerName, false, peer);
    const pendingPackage = (await queued).request().postDataJSON() as object;
    expect(await (await owner.request.get(joinsPath)).json()).toMatchObject([{ device_id: pendingId }]);

    await createGroup(peer, "Other membership");
    await expect(activeGroup(peer)).toHaveText("Other membership");
    await openGroup(peer, room);
    await peerRow.getByRole("button", { name: "Remove member" }).click();
    await expect(owner.getByText("Epoch 4", { exact: true })).toBeVisible();
    await expect(peerRow).toHaveCount(0);
    await expect(panel.locator(".people-state")).toHaveText("2");
    await expect(senderLabel("From the first enrolled browser")).toHaveText(peerName);
    await expect(senderLabel("From the second enrolled browser")).toHaveText(peerName);
    for (const page of [peer, sibling]) {
      await openGroup(page, room);
      await expect(page.getByText("Membership ended")).toBeVisible();
      expect((await page.request.get(path + "/roster")).status()).toBe(403);
    }
    expect(await (await owner.request.get(joinsPath)).json()).toEqual([]);
    expect((await pending.request.post(joinsPath, { headers: writeHeaders(pending), data: pendingPackage })).status()).toBe(403);
    expect(await (await peer.request.get("/api/groups")).json()).toMatchObject([{ group_name: "Other membership" }]);
    await expect(options).toHaveText(["Select a friend", peerName]);

    await send(owner, "After account removal");
    await expect(remaining.getByText("After account removal", { exact: true })).toBeVisible();
    await send(remaining, "Still enrolled");
    await expect(messages).toContainText("Still enrolled");
  } finally {
    await Promise.all(contexts.map((context) => context.close()));
  }
});


test("live Garage media sends, plays and restores encrypted image and video attachments", async ({ browser, baseURL }) => {
  test.skip(process.env.BROWSER_CLIENT_TEST_MEDIA !== "1", "Needs the opt-in development Garage deployment");
  if (!baseURL) throw new Error("Missing browser test URL.");
  test.setTimeout(120_000);
  const aliceContext = await browser.newContext({ baseURL });
  const bobContext = await browser.newContext({ baseURL });
  const replacementContext = await browser.newContext({ baseURL, userAgent: "Mozilla/5.0 (Android) Firefox/132.0" });
  const historyPassphrase = "synthetic media history passphrase";
  const room = "Development media room";
  try {
    // Use the ordinary Blob download path for the small fixture. File picker streaming is tested independently.
    await bobContext.addInitScript(() => Object.defineProperty(window, "showSaveFilePicker", { value: undefined }));
    const alice = await aliceContext.newPage();
    const bob = await bobContext.newPage();
    await authenticate(alice, "live-media-alice", true);
    await authenticate(bob, "live-media-bob", true);
    await joinPair(alice, bob, room);
    const groupId = await activeGroupId(alice);
    await openSettings(bob, "Recover history");
    await bob.getByLabel("History passphrase").fill(historyPassphrase);
    await bob.getByRole("button", { name: "Unlock personal history" }).click();
    await expect(bob.getByText("History key version 1")).toBeVisible();
    await openGroup(bob, room);

    const image = await readFile(new URL("./fixtures/green.png", import.meta.url));
    const video = await readFile(new URL("./fixtures/green.webm", import.meta.url));
    const fileInput = alice.getByLabel("Attachment files");
    let allowPart: (() => void) | undefined;
    let reachedPart: (() => void) | undefined;
    const partReached = new Promise<void>((resolve) => { reachedPart = resolve; });
    const partPaused = new Promise<void>((resolve) => { allowPart = resolve; });
    await alice.route("**/attachments/*/parts/*", async (route) => {
      reachedPart?.();
      await partPaused;
      await route.abort().catch(() => {});
    }, { times: 1 });
    await fileInput.setInputFiles({ name: "cancelled.png", mimeType: "image/png", buffer: image });
    await expect(alice.getByRole("img", { name: "Preview of cancelled.png" })).toBeVisible();
    await alice.getByRole("button", { name: "Send", exact: true }).click();
    await partReached;
    await expect(alice.getByText("Uploading encrypted attachments…", { exact: true })).toBeVisible();
    await alice.getByRole("button", { name: "Cancel upload", exact: true }).click();
    allowPart?.();
    await expect(alice.getByText("Attachment upload cancelled.", { exact: true })).toBeVisible();
    const beforeSend = await alice.request.get("/api/groups/" + groupId + "/epochs/1/messages");
    expect(await beforeSend.json()).toMatchObject({ accepted: 0 });

    await fileInput.setInputFiles({ name: "green.png", mimeType: "image/png", buffer: image });
    await expect(alice.getByRole("img", { name: "Preview of green.png" })).toBeVisible();
    let interrupted = false;
    await alice.route("**/attachments/*/parts/*", (route) => {
      if (!interrupted) {
        interrupted = true;
        return route.abort();
      }
      return route.continue();
    });
    await alice.getByRole("button", { name: "Send", exact: true }).click();
    await expect(alice.getByRole("button", { name: "Retry upload", exact: true })).toBeVisible();
    await alice.getByRole("button", { name: "Retry upload", exact: true }).click();
    await expect(alice.getByText("Attachment message sent.", { exact: true })).toBeVisible();
    const first = bob.getByRole("list", { name: "Messages", exact: true }).getByRole("region", { name: "green.png", exact: true });
    await expect(first.getByRole("img", { name: "green.png", exact: true })).toBeVisible();
    expect(await first.getByRole("img").evaluate((image: HTMLImageElement) => [image.naturalWidth, image.naturalHeight])).toEqual([4, 3]);
    await first.getByRole("button", { name: "View full image" }).click();
    await expect(bob.getByRole("dialog", { name: "green.png" }).getByRole("img")).toBeVisible();
    await bob.getByRole("button", { name: "Close image" }).click();

    const composer = alice.locator(".composer");
    const drop = await alice.evaluateHandle((bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], "green.webm", { type: "video/webm" }));
      return transfer;
    }, Array.from(video));
    await composer.dispatchEvent("drop", { dataTransfer: drop });
    await expect(alice.getByRole("button", { name: "Remove green.webm" })).toBeVisible();
    await alice.getByRole("textbox", { name: "Message" }).evaluate((input, bytes) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array(bytes)], "pasted-green.png", { type: "image/png" }));
      input.dispatchEvent(new ClipboardEvent("paste", { clipboardData: transfer, bubbles: true, cancelable: true }));
    }, Array.from(image));
    await expect(alice.getByRole("img", { name: "Preview of pasted-green.png" })).toBeVisible();
    await send(alice, "Together in one encrypted message");
    const mixed = bob.getByRole("list", { name: "Messages", exact: true }).locator(":scope > li")
      .filter({ hasText: "Together in one encrypted message" });
    await expect(mixed.getByRole("region")).toHaveCount(2);
    await expect(mixed.getByRole("region").nth(0)).toHaveAttribute("aria-label", "green.webm");
    await expect(mixed.getByRole("region").nth(1)).toHaveAttribute("aria-label", "pasted-green.png");
    const packet = await bob.request.get("/api/groups/" + groupId + "/epochs/1/messages");
    expect(await packet.json()).toMatchObject({ accepted: 2, messages: [
      { attachment_ids: [expect.any(String)] }, { attachment_ids: [expect.any(String), expect.any(String)] },
    ] });
    const card = mixed.getByRole("region", { name: "green.webm" });
    await card.getByRole("button", { name: "Load video" }).click();
    const player = card.locator("video");
    await expect.poll(() => player.evaluate((element: HTMLVideoElement) => element.readyState)).toBeGreaterThan(1);
    expect(await player.evaluate(async (element: HTMLVideoElement) => {
      element.muted = true;
      await element.play();
      element.pause();
      element.currentTime = 0.5;
      return { duration: element.duration > 0, paused: element.paused, seeking: element.seekable.length > 0 };
    })).toMatchObject({ duration: true, paused: true, seeking: true });
    const downloaded = bob.waitForEvent("download");
    await card.getByRole("button", { name: "Download original" }).click();
    const original = await downloaded;
    expect(original.suggestedFilename()).toBe("green.webm");
    const originalPath = await original.path();
    expect(await readFile(originalPath)).toEqual(video);

    // The archive prunes the original epoch when both devices advance and acknowledge.
    for (let index = 0; index < 5; index++) await send(alice, "Media rotation " + index);
    const epochPath = "/api/groups/" + groupId + "/epochs/1/messages";
    await expect.poll(async () => {
      await sync(alice);
      await sync(bob);
      return (await bob.request.get(epochPath)).status();
    }).toBe(410);
    await bob.reload();
    await expect(profile(bob)).toContainText("live-media-bob");
    await openGroup(bob, room);
    await expect(bob.getByRole("list", { name: "Messages", exact: true }).getByRole("region", { name: "green.webm" })).toHaveCount(1);

    const replacement = await replacementContext.newPage();
    await submitCredentials(replacement, "live-media-bob");
    await approveSignIn(bob, replacement, historyPassphrase);
    await signedInDevice(replacement, "live-media-bob");
    await expect(replacement.getByLabel("Personal history sync")).toHaveText("Personal history synced");
    await openSettings(replacement, "Recover history");
    const restored = replacement.getByRole("list", { name: "Saved messages" });
    await expect(restored.getByRole("region", { name: "green.png", exact: true })).toHaveCount(1);
    await expect(restored.getByRole("region", { name: "green.webm", exact: true })).toHaveCount(1);
    const restoredImage = restored.getByRole("region", { name: "green.png", exact: true });
    await restoredImage.getByRole("button", { name: "View full image" }).click();
    await expect(replacement.getByRole("dialog", { name: "green.png" }).getByRole("img")).toBeVisible();
  } finally {
    await Promise.all([aliceContext.close(), bobContext.close(), replacementContext.close()]);
  }
});

test("the media picker rejects SVG and keeps text messaging available during a Garage outage", async ({ page }) => {
  await authenticate(page, "offline-media-composer", true);
  await createGroup(page, "Offline media composer");
  const file = page.getByLabel("Attachment files");
  await file.setInputFiles({
    name: "unsafe.svg", mimeType: "image/svg+xml",
    buffer: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>throw 1</script></svg>'),
  });
  await expect(page.getByRole("alert").filter({ hasText: "not a supported" })).toBeVisible();
  const image = await readFile(new URL("./fixtures/green.png", import.meta.url));
  const webm = await readFile(new URL("./fixtures/green.webm", import.meta.url));
  let limit = 1000;
  let available = true;
  await page.route("**/api/groups/*/attachments", (route) => available ? route.fulfill({
    json: { format_version: 1, chunk_bytes: 8 * 1024 ** 2, max_plaintext_bytes: limit,
      max_message_plaintext_bytes: 1200, max_per_message: 2, max_range_bytes: 32 * 1024 ** 2 },
  }) : route.fulfill({ status: 503, json: { detail: "Media storage is temporarily unavailable." } }));
  await file.setInputFiles([
    { name: "remove.png", mimeType: "image/png", buffer: image },
    { name: "remove.webm", mimeType: "video/webm", buffer: webm },
  ]);
  await expect(page.getByRole("img", { name: "Preview of remove.png" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove remove.webm" })).toBeVisible();
  await page.getByRole("button", { name: "Remove remove.png" }).click();
  await page.getByRole("button", { name: "Remove remove.webm" }).click();
  await expect(page.getByRole("list", { name: "Selected attachments" })).toHaveCount(0);
  limit = 50;
  await file.setInputFiles({ name: "over-limit.png", mimeType: "image/png", buffer: image });
  await expect(page.getByRole("alert").filter({ hasText: "per-file limit" })).toBeVisible();
  available = false;
  await file.setInputFiles({ name: "offline.png", mimeType: "image/png", buffer: image });
  await expect(page.getByRole("alert").filter({ hasText: "Media storage is temporarily unavailable" })).toBeVisible();
  await send(page, "Text works while media is unavailable");
  await expect(page.getByRole("list", { name: "Messages", exact: true }).getByText("Text works while media is unavailable")).toBeVisible();
});

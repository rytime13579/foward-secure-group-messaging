import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";

export const password = "test-only long passphrase";

export function hold() {
  let release = () => {};
  const untilReleased = new Promise<void>((resolve) => { release = resolve; });
  return { untilReleased, release };
}

export async function submitCredentials(page: Page, username: string, register = false) {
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

export async function approveSignIn(root: Page, requester: Page, passphrase?: string) {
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

export async function authenticate(page: Page, username: string, register = false, root?: Page) {
  await submitCredentials(page, username, register);
  if (root) {
    await keepSession(root, username);
    await approveSignIn(root, page);
  }
  return signedInDevice(page, username);
}

export async function signedInDevice(page: Page, username: string) {
  await expect(profile(page)).toContainText(username);
  const session = await page.request.get("/api/browser/session");
  expect(session.ok()).toBe(true);
  const { device_id } = await session.json() as { device_id: string };
  expect(device_id).toMatch(/^browser-[a-f0-9]{32}$/);
  return device_id;
}

export function profile(page: Page) {
  return page.getByRole("complementary", { name: "Workspace sidebar" }).locator("footer");
}

export function groups(page: Page) {
  return page.getByRole("navigation", { name: "Groups", exact: true });
}

export function activeGroup(page: Page) {
  return groups(page).getByRole("button").and(page.locator('[aria-current="page"]'));
}

export async function activeGroupId(page: Page) {
  const id = await activeGroup(page).getAttribute("value");
  if (!id) throw new Error("Missing selected group ID.");
  return id;
}

export async function openGroup(page: Page, name: string) {
  await groups(page).getByRole("button", { name, exact: true }).click();
}

export async function openPage(page: Page, name: "Friends" | "Inbox" | "Settings") {
  await page.getByRole("complementary", { name: "Workspace sidebar" }).getByRole("button", { name, exact: true }).click();
}

export async function openSettings(page: Page, tab: "Manage devices" | "Recover history") {
  await openPage(page, "Settings");
  await page.getByRole("tablist", { name: "Settings" }).getByRole("tab", { name: tab }).click();
}

export async function createGroup(page: Page, name: string) {
  await page.getByRole("button", { name: "Create group chat" }).click();
  const dialog = page.getByRole("dialog", { name: "Create group chat" });
  await dialog.getByLabel("Group name").fill(name);
  await dialog.getByRole("button", { name: "Create", exact: true }).click();
}

export async function sync(page: Page) {
  await page.getByRole("button", { name: "Sync chat" }).click();
  await expect(page.getByRole("button", { name: "Sync chat" })).toBeEnabled();
}

export async function send(page: Page, text: string) {
  await page.getByLabel("Message", { exact: true }).fill(text);
  await page.getByRole("button", { name: "Send", exact: true }).click();
}

export function writeHeaders(page: Page) {
  return { Origin: new URL(page.url()).origin, "X-Chat-CSRF": "1" };
}

export async function requestFriend(inviter: Page, accountId: string) {
  const response = await inviter.request.post("/api/browser/friend-requests", {
    headers: writeHeaders(inviter), data: { recipient_id: accountId },
  });
  expect(response.ok()).toBe(true);
}

export async function befriend(inviter: Page, invitee: Page) {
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

export async function inviteAccount(inviter: Page, invitee: Page, friendsAlready = false) {
  if (!friendsAlready) await befriend(inviter, invitee);
  const { account_id } = await browserIdentity(invitee);
  await sync(inviter);
  const target = inviter.getByLabel("Friend to invite");
  await expect(target.locator(`option[value="${account_id}"]`)).toHaveCount(1);
  await target.selectOption(account_id);
  await inviter.getByRole("button", { name: "Invite friend", exact: true }).click();
  await expect(target).toHaveValue("");
}

export type BrowserIdentity = { device_id: string; account_id: string; username: string; device_challenge: string };
export async function browserIdentity(page: Page): Promise<BrowserIdentity> {
  const session = await page.request.get("/api/browser/session");
  expect(session.ok()).toBe(true);
  return await session.json() as BrowserIdentity;
}

export async function keepSession(page: Page, username: string) {
  // A signup in another context can wait for the shared rate limit and outlast this session.
  const response = await page.request.get("/api/browser/session");
  if (response.status() === 401) await authenticate(page, username);
  else expect(response.ok()).toBe(true);
}

export async function joinPair(founder: Page, member: Page, name: string) {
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

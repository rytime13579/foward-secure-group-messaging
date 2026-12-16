import { ed25519 } from "@noble/curves/ed25519.js";
import type { GeneratedKeyPackage } from "discord2-security-ts";
import { createChatSecurity } from "./chatService";
import { base64, unbase64 } from "./membershipCodec";

export interface BrowserSession {
  username: string;
  account_id?: string;
  device_id: string | null;
  device_challenge: string;
  pending_login?: PendingLogin | null;
}

export interface PendingLogin {
  request_id: string;
  state: "pending" | "approved" | "denied" | "expired" | "unavailable";
  root_label: string;
  code: string | null;
}

export interface LoginRequest {
  request_id: string;
  browser_name: string | null;
  os_name: string | null;
  created_at: string;
  history_recipient_key: string | null;
}

export interface HistoryEnvelope {
  public_key: string;
  ciphertext: string;
}

export interface BrowserDevice {
  device_id: string;
  revoked: boolean;
  group_approved: boolean;
  is_root?: boolean;
  browser_name: string | null;
  os_name: string | null;
  label: string | null;
}

export class BrowserAuthError extends Error {
  readonly status: number;

  constructor(status: number, message: string, readonly archiveRejection: string | null = null,
    readonly retryAfter: string | null = null) {
    super(message);
    this.status = status;
  }
}

export async function request<T>(path: string, method = "GET", body?: unknown, signal?: AbortSignal, keepalive = false): Promise<T> {
  const response = await fetch(path, {
    method,
    credentials: "same-origin",
    cache: "no-store",
    keepalive,
    ...(method === "GET" ? {} : { headers: { "X-Chat-CSRF": "1", "Content-Type": "application/json" } }),
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    ...(signal === undefined ? {} : { signal }),
  });
  if (!response.ok) {
    const error: unknown = await response.json().catch(() => null);
    const detail = error && typeof error === "object" && "detail" in error && typeof error.detail === "string"
      ? error.detail : "Could not reach the chat server.";
    throw new BrowserAuthError(response.status, detail, response.headers.get("X-Archive-Rejection"),
      response.headers.get("Retry-After"));
  }
  return (response.status === 204 ? undefined : await response.json()) as T;
}

export async function loadDeviceSecurity(username: string, deviceId: string) {
  const { seed, offer } = await updateLocalDevice(username, (current) => current);
  if (offer?.deviceId !== deviceId) throw new Error("This device identity is unavailable.");
  return createChatSecurity({ userId: deviceId, displayName: username, signingPrivateKey: seed });
}

export function getSession(signal?: AbortSignal): Promise<BrowserSession> {
  return request("/api/browser/session", "GET", undefined, signal);
}

export function listDevices(signal?: AbortSignal): Promise<BrowserDevice[]> {
  return request("/api/browser/devices", "GET", undefined, signal);
}

export function labelDevice(deviceId: string, label: string): Promise<BrowserDevice> {
  return request("/api/browser/devices/" + encodeURIComponent(deviceId), "PATCH", { label });
}

export async function approveGroupDevice(currentDeviceId: string, target: string): Promise<BrowserDevice> {
  const proof = await signAsDevice(currentDeviceId, "6200 browser group approval v1\0", target);
  return request("/api/browser/devices/" + encodeURIComponent(target) + "/group-approval", "PUT", { proof_b64: proof });
}

export async function designateRoot(currentDeviceId: string): Promise<BrowserDevice> {
  const proof = await signAsDevice(currentDeviceId, "6200 browser root setup v1\0");
  return request("/api/browser/root-device", "PUT", { proof_b64: proof });
}

export function listLoginRequests(signal?: AbortSignal): Promise<LoginRequest[]> {
  return request("/api/browser/login-requests", "GET", undefined, signal);
}

export function cancelLogin(id: string): Promise<void> {
  return request("/api/browser/pending-login/" + encodeURIComponent(id), "DELETE");
}

export async function decideLogin(currentDeviceId: string, item: LoginRequest, decision: "approve" | "deny",
  code?: string, history?: HistoryEnvelope | "no_backup",
): Promise<void> {
  let context = item.request_id + decision + (code ?? "");
  if (history !== undefined && item.history_recipient_key) {
    context += "history\0" + item.history_recipient_key;
    if (history !== "no_backup") context += history.public_key + history.ciphertext;
  }
  const proof = await signAsDevice(currentDeviceId, "6200 browser login decision v1\0", context);
  return request("/api/browser/login-requests/" + encodeURIComponent(item.request_id) + "/decision", "PUT", {
    decision, code, history, proof_b64: proof,
  });
}

async function signAsDevice(currentDeviceId: string, label: string, suffix = ""): Promise<string> {
  const session = await getSession();
  if (session.device_id !== currentDeviceId) throw new BrowserAuthError(401, "This browser session has changed.");
  const { seed } = await updateLocalDevice(session.username, (current) => {
    if (current.offer?.deviceId !== currentDeviceId) throw new Error("This device identity is unavailable.");
    return current;
  });
  return signChallenge(seed, session, label, suffix);
}

function signChallenge(seed: Uint8Array, session: BrowserSession, label: string, suffix = ""): string {
  const encoder = new TextEncoder();
  const prefix = encoder.encode(label);
  const challenge = unbase64(session.device_challenge);
  const context = encoder.encode(suffix);
  const proof = new Uint8Array(prefix.length + challenge.length + context.length);
  proof.set(prefix);
  proof.set(challenge, prefix.length);
  proof.set(context, prefix.length + challenge.length);
  return base64(ed25519.sign(proof, seed));
}

export function authenticate(mode: "signup" | "signin", username: string, password: string): Promise<BrowserSession> {
  return request("/api/browser/" + mode, "POST", { username, password });
}

export function signOut(): Promise<void> {
  return request("/api/browser/signout", "POST");
}

export function renewSession(): Promise<BrowserSession> {
  return request("/api/browser/session/renew", "POST");
}

export function revokeDevice(deviceId: string): Promise<void> {
  return request("/api/browser/devices/" + encodeURIComponent(deviceId), "DELETE");
}

interface StoredPackage {
  deviceId: string;
  packageId: string;
  credential: Uint8Array;
  initPublicKey: Uint8Array;
  leafPublicKey: Uint8Array;
  signingPublicKey: Uint8Array;
  signature: Uint8Array;
  initPrivateKey: Uint8Array;
  leafPrivateKey: Uint8Array;
}

interface LocalDevice {
  seed: Uint8Array;
  offer?: StoredPackage;
  historyPair?: CryptoKeyPair;
  historyRequestId?: string;
  rootHistory?: ProtectedHistory | "no_backup";
  loginHistory?: { requestId: string; credential: ProtectedHistory | "no_backup"; acknowledged: boolean };
}

export interface ProtectedHistory {
  key: CryptoKey;
  ciphertext: string;
}

function openDeviceStore(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("group-chat-browser", 1);
    open.onupgradeneeded = () => { open.result.createObjectStore("devices"); };
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
}

export async function updateLocalDevice(username: string, update: (current: LocalDevice) => LocalDevice): Promise<LocalDevice> {
  const db = await openDeviceStore();
  try {
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction("devices", "readwrite", { durability: "strict" });
      const store = transaction.objectStore("devices");
      const read = store.get(username);
      let updated: LocalDevice;
      read.onsuccess = () => {
        try {
          updated = update((read.result as LocalDevice | undefined) ?? {
            seed: crypto.getRandomValues(new Uint8Array(32)),
          });
          store.put(updated, username);
        } catch (error) {
          reject(error);
          transaction.abort();
        }
      };
      transaction.oncomplete = () => resolve(updated);
      transaction.onabort = () => reject(transaction.error ?? new Error("Could not save the browser identity."));
    });
  } finally {
    db.close();
  }
}

function storedOffer(deviceId: string, { publicPackage, privatePackage }: GeneratedKeyPackage): StoredPackage {
  return {
    deviceId, packageId: publicPackage.packageId, credential: publicPackage.credential,
    initPublicKey: publicPackage.initPublicKey, leafPublicKey: publicPackage.leafPublicKey,
    signingPublicKey: publicPackage.signingPublicKey, signature: publicPackage.signature,
    initPrivateKey: privatePackage.initPrivateKey, leafPrivateKey: privatePackage.leafPrivateKey,
  };
}

export async function enrollBrowser(session: BrowserSession): Promise<BrowserSession> {
  let local = await updateLocalDevice(session.username, (current) => current);
  if (!session.device_id && !local.historyPair) {
    const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    local = await updateLocalDevice(session.username, (current) => current.historyPair ? current : { ...current, historyPair: pair });
  }
  const { seed, historyPair } = local;
  const recipient = !session.device_id && historyPair
    ? base64(new Uint8Array(await crypto.subtle.exportKey("raw", historyPair.publicKey))) : undefined;
  const bound = await request<BrowserSession>("/api/browser/device", "POST", {
    signing_public_key_b64: base64(ed25519.getPublicKey(seed)),
    history_recipient_key: recipient,
    proof_b64: signChallenge(seed, session, "6200 browser device v1\0", recipient),
  });
  if (!bound.pending_login) await publishDevicePackage(bound);
  return bound;
}

export async function exchangeLogin(session: BrowserSession, pending: PendingLogin): Promise<BrowserSession> {
  const { seed } = await updateLocalDevice(session.username, (current) => ({ ...current, historyRequestId: pending.request_id }));
  const bound = await request<BrowserSession>("/api/browser/pending-login/exchange", "POST", {
    signing_public_key_b64: base64(ed25519.getPublicKey(seed)),
    proof_b64: signChallenge(seed, session, "6200 browser login exchange v1\0", pending.request_id),
  });
  await publishDevicePackage(bound);
  return bound;
}

async function publishDevicePackage(session: BrowserSession): Promise<void> {
  const { username, device_id: deviceId } = session;
  if (!deviceId) throw new Error("The server did not bind this browser to a device.");

  const { offer } = await updateLocalDevice(username, (current) => {
    if (current.offer?.deviceId === deviceId) return current;
    const security = createChatSecurity({ userId: deviceId, displayName: username, signingPrivateKey: current.seed });
    const [generated] = security.generateKeyPackages();
    if (!generated) throw new Error("Could not generate a device key package.");
    return { ...current, offer: storedOffer(deviceId, generated) };
  });
  if (!offer) throw new Error("Could not load the device key package.");
  await request("/api/users/" + encodeURIComponent(deviceId) + "/key-packages/" + encodeURIComponent(offer.packageId), "PUT", {
    package_id: offer.packageId, credential: base64(offer.credential),
    init_public_key: base64(offer.initPublicKey), leaf_public_key: base64(offer.leafPublicKey),
    signing_public_key: base64(offer.signingPublicKey), signature: base64(offer.signature),
  });
}

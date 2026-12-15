import { BrowserAuthError, request } from "./browserAuth";
import { base64, unbase64 } from "./membershipCodec";
import { validateMessageAttachments } from "./messageContent";
import type { MessageContent } from "./messageContent";

interface Backup {
  version: number;
  salt: string;
  ciphertext: string;
}

export interface HistoryUpload {
  message_id: string;
  key_version: number;
  ciphertext: string;
}

interface RemoteEntry extends HistoryUpload {
  sequence: number;
}

export interface PersonalMessage extends MessageContent {
  id: string;
  group: string;
  title: string;
  sender: string;
  index: number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const algorithm = "AES-GCM";
const historyTimeout = () => AbortSignal.timeout(10_000);

function formatRecoverySecret(key: Uint8Array): string {
  return "ghr1." + base64(key).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function passwordKey(passphrase: string, salt: string): Promise<CryptoKey> {
  const password = await crypto.subtle.importKey("raw", encoder.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: new Uint8Array(unbase64(salt)), iterations: 600_000, hash: "SHA-256" },
    password, { name: algorithm, length: 256 }, true, ["encrypt", "decrypt"],
  );
}

async function importHistoryKey(value: string): Promise<CryptoKey> {
  const bytes = new Uint8Array(unbase64(value));
  if (bytes.length !== 32) throw new Error("Invalid history key.");
  return crypto.subtle.importKey("raw", bytes, algorithm, false, ["encrypt", "decrypt"]);
}

export async function seal(key: CryptoKey, aad: string, value: unknown): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = new Uint8Array(await crypto.subtle.encrypt(
    { name: algorithm, iv, additionalData: encoder.encode(aad) }, key, encoder.encode(JSON.stringify(value)),
  ));
  const packet = new Uint8Array(iv.length + encrypted.length);
  packet.set(iv);
  packet.set(encrypted, iv.length);
  return base64(packet);
}

export async function open(key: CryptoKey, aad: string, value: string): Promise<unknown> {
  const packet = new Uint8Array(unbase64(value));
  const decoded = await crypto.subtle.decrypt(
    { name: algorithm, iv: packet.subarray(0, 12), additionalData: encoder.encode(aad) }, key, packet.subarray(12),
  );
  return JSON.parse(decoder.decode(decoded)) as unknown;
}

async function importMessageIdKey(root: string): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", new Uint8Array(unbase64(root)), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({
    name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: encoder.encode("group-chat personal message ID v1"),
  }, material, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

async function messageId(key: CryptoKey, group: string, id: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(JSON.stringify([group, id]))));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function parsePersonalMessage(value: unknown): PersonalMessage {
  if (!(value !== null && typeof value === "object"
    && "id" in value && typeof value.id === "string"
    && "group" in value && typeof value.group === "string"
    && "title" in value && typeof value.title === "string"
    && "sender" in value && typeof value.sender === "string"
    && "text" in value && typeof value.text === "string"
    && "index" in value && typeof value.index === "number" && Number.isSafeInteger(value.index) && value.index > 0)) {
    throw new Error("Invalid personal history entry.");
  }
  const attachments = "attachments" in value ? validateMessageAttachments(value.attachments, value.group) : [];
  return { id: value.id, group: value.group, title: value.title, sender: value.sender,
    text: value.text, index: value.index, ...(attachments.length ? { attachments } : {}) };
}

export class PersonalHistory {
  #version = 0;
  #keys: string[] = [];
  #importedKeys: CryptoKey[] = [];
  #messageIdKey?: CryptoKey;
  #cursor = 0;
  #messages: PersonalMessage[] = [];

  private constructor(private readonly account: string, private readonly salt: string, private readonly wrappingKey: CryptoKey) {}

  private static endpoint(account: string): string {
    return "/api/browser/history/" + encodeURIComponent(account);
  }

  private static async backup(account: string): Promise<Backup | null> {
    try {
      return await request<Backup>(this.endpoint(account) + "/backup", "GET", undefined, historyTimeout());
    } catch (error) {
      if (error instanceof BrowserAuthError && error.status === 404) return null;
      throw error;
    }
  }

  static async hasBackup(account: string): Promise<boolean> {
    return await this.backup(account) !== null;
  }

  static async unlock(account: string, passphrase: string, create = true): Promise<PersonalHistory> {
    const saved = await this.backup(account);
    const salt = saved?.salt ?? base64(crypto.getRandomValues(new Uint8Array(16)));
    const history = new PersonalHistory(account, salt, await passwordKey(passphrase, salt));
    if (saved) {
      await history.load(saved);
      return history;
    }
    if (!create) throw new Error("The history key backup is unavailable.");
    try {
      await history.rotate();
      return history;
    } catch (error) {
      // Another browser can initialize the account while this one derives its key.
      if (!(error instanceof BrowserAuthError) || error.status !== 409) throw error;
      const winner = await this.backup(account);
      if (!winner) throw error;
      const restored = new PersonalHistory(account, winner.salt, await passwordKey(passphrase, winner.salt));
      await restored.load(winner);
      return restored;
    }
  }

  static async recover(account: string, secret: string): Promise<PersonalHistory> {
    const encoded = /^ghr1\.([A-Za-z0-9_-]{43})$/.exec(secret)?.[1];
    if (!encoded) throw new Error("Invalid history recovery secret.");
    const material = new Uint8Array(unbase64(encoded.replace(/-/g, "+").replace(/_/g, "/") + "="));
    if (formatRecoverySecret(material) !== secret) throw new Error("Invalid history recovery secret.");
    const backup = await this.backup(account);
    if (!backup) throw new Error("The history key backup is unavailable.");
    const key = await crypto.subtle.importKey(
      "raw", material,
      algorithm, true, ["encrypt", "decrypt"],
    );
    const history = new PersonalHistory(account, backup.salt, key);
    await history.load(backup, "Could not unlock the history backup with this recovery secret.");
    return history;
  }

  async recoverySecret(): Promise<string> {
    const key = await crypto.subtle.exportKey("raw", this.wrappingKey);
    return formatRecoverySecret(new Uint8Array(key));
  }

  get version(): number {
    return this.#version;
  }

  get messages(): readonly PersonalMessage[] {
    return [...this.#messages];
  }

  private context(kind: "backup" | "entry", version: number, id = ""): string {
    return JSON.stringify(["group-chat personal history v1", this.account, kind, version, id]);
  }

  private async load(backup: Backup, unlockError = "Could not unlock the history backup with this passphrase."): Promise<void> {
    if (backup.salt !== this.salt || backup.version < this.#version) throw new Error("Unexpected history key backup.");
    if (backup.version === this.#version) return;
    let keys: unknown;
    try {
      keys = await open(this.wrappingKey, this.context("backup", backup.version), backup.ciphertext);
    } catch {
      throw new Error(unlockError);
    }
    if (!Array.isArray(keys) || keys.length !== backup.version
        || !keys.every((key): key is string => typeof key === "string")
        || this.#keys.some((key, index) => key !== keys[index])) {
      throw new Error("The history backup is missing a saved key.");
    }
    const root = keys[0];
    if (!root) throw new Error("The history backup is missing its first key.");
    const [imported, idKey] = await Promise.all([
      Promise.all(keys.map(importHistoryKey)),
      this.#messageIdKey ?? importMessageIdKey(root),
    ]);
    this.#importedKeys = imported;
    this.#messageIdKey = idKey;
    this.#keys = keys;
    this.#version = backup.version;
  }

  async refresh(): Promise<void> {
    const latest = await PersonalHistory.backup(this.account);
    if (!latest) throw new Error("The history key backup is unavailable.");
    await this.load(latest);
  }

  async rotate(): Promise<void> {
    const keys = [...this.#keys, base64(crypto.getRandomValues(new Uint8Array(32)))];
    const ciphertext = await seal(this.wrappingKey, this.context("backup", keys.length), keys);
    const saved = await request<Backup>(PersonalHistory.endpoint(this.account) + "/backup", "PUT", {
      expected_version: this.#version, salt: this.salt, ciphertext,
    }, historyTimeout());
    await this.load(saved);
  }

  async encrypt(message: PersonalMessage): Promise<HistoryUpload> {
    const version = this.#version;
    const key = this.#importedKeys[version - 1];
    const idKey = this.#messageIdKey;
    if (!key || !idKey) throw new Error("Unlock personal history first.");
    const id = await messageId(idKey, message.group, message.id);
    const ciphertext = await seal(key, this.context("entry", version, id), parsePersonalMessage(message));
    return { message_id: id, key_version: version, ciphertext };
  }

  async upload(entry: HistoryUpload): Promise<void> {
    const { message_id, ...payload } = entry;
    await request(PersonalHistory.endpoint(this.account) + "/entries/" + message_id, "PUT", payload, historyTimeout());
  }

  async restore(): Promise<void> {
    const idKey = this.#messageIdKey;
    if (!idKey) throw new Error("Unlock personal history first.");
    while (true) {
      const page = await request<RemoteEntry[]>(PersonalHistory.endpoint(this.account) + "/entries?after=" + this.#cursor,
        "GET", undefined, historyTimeout());
      for (const entry of page) {
        if (entry.key_version > this.#version) await this.refresh();
        const key = this.#importedKeys[entry.key_version - 1];
        if (!key) throw new Error("A saved message needs an unavailable history key.");
        const message = parsePersonalMessage(await open(
          key, this.context("entry", entry.key_version, entry.message_id), entry.ciphertext,
        ));
        if (await messageId(idKey, message.group, message.id) !== entry.message_id) {
          throw new Error("Invalid personal history entry.");
        }
        this.#messages.push(message);
        this.#cursor = entry.sequence;
      }
      if (page.length < 100) return;
    }
  }
}

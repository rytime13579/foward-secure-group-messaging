import { BrowserAuthError, request, updateLocalDevice } from "./browserAuth";
import type { HistoryEnvelope, ProtectedHistory } from "./browserAuth";
import { openPairingSecret, sealPairingSecret } from "./historyPairing";
import { base64 } from "./membershipCodec";
import { open, PersonalHistory, seal } from "./personalHistory";

interface ApprovedTransfer {
  request_id: string;
  recipient_key: string;
  envelope: HistoryEnvelope | null;
}

const path = "/api/browser/login-history";

function context(deviceId: string, purpose: string): string {
  return JSON.stringify(["group-chat protected history credential v1", deviceId, purpose]);
}

async function protect(deviceId: string, purpose: string, secret: string): Promise<ProtectedHistory> {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  return { key, ciphertext: await seal(key, context(deviceId, purpose), secret) };
}

async function reveal(deviceId: string, purpose: string, saved: ProtectedHistory): Promise<string> {
  const secret = await open(saved.key, context(deviceId, purpose), saved.ciphertext);
  if (typeof secret !== "string") throw new Error("The protected history credential is invalid.");
  return secret;
}

async function localDevice(account: string, deviceId: string) {
  return updateLocalDevice(account, (current) => {
    if (current.offer?.deviceId !== deviceId) throw new Error("This browser identity has changed.");
    return current;
  });
}

export async function rootHistorySetup(account: string, deviceId: string): Promise<"ready" | "unlock" | "no_backup"> {
  const [local, backup] = await Promise.all([localDevice(account, deviceId), PersonalHistory.hasBackup(account)]);
  if (backup) return local.rootHistory && local.rootHistory !== "no_backup" ? "ready" : "unlock";
  return local.rootHistory ? "ready" : "no_backup";
}

export async function setUpRootHistory(account: string, deviceId: string, passphrase?: string): Promise<void> {
  const history = passphrase === undefined ? null : await PersonalHistory.unlock(account, passphrase, false);
  if (!history && await PersonalHistory.hasBackup(account)) throw new Error("Unlock your history backup to finish setup.");
  const credential = history ? await protect(deviceId, "root", await history.recoverySecret()) : "no_backup";
  await updateLocalDevice(account, (current) => {
    if (current.offer?.deviceId !== deviceId) throw new Error("This browser identity has changed.");
    return { ...current, rootHistory: credential };
  });
}

export async function authorizeHistory(
  account: string, deviceId: string, requestId: string, recipientKey: string,
): Promise<HistoryEnvelope | "no_backup"> {
  const [local, backup] = await Promise.all([localDevice(account, deviceId), PersonalHistory.hasBackup(account)]);
  if (!local.rootHistory || (local.rootHistory === "no_backup" && backup)) {
    throw new Error("Set up automatic history transfer before approving.");
  }
  if (!backup || local.rootHistory === "no_backup") return "no_backup";
  const secret = await reveal(deviceId, "root", local.rootHistory);
  return sealPairingSecret(account, { pairing_id: requestId, public_key: recipientKey }, secret, true);
}

export async function receiveApprovedHistory(
  account: string, deviceId: string, signal: AbortSignal, started: () => void,
): Promise<PersonalHistory | "no_backup" | null> {
  const local = await localDevice(account, deviceId);
  let receipt = local.loginHistory;
  if (!receipt?.acknowledged) {
    const transfer = await request<ApprovedTransfer | null>(path, "GET", undefined, signal);
    if (transfer && transfer.request_id !== receipt?.requestId) {
      started();
      if (!local.historyPair || transfer.request_id !== local.historyRequestId) {
        throw new Error("History transfer does not match this browser's sign-in request.");
      }
      const recipientKey = base64(new Uint8Array(await crypto.subtle.exportKey("raw", local.historyPair.publicKey)));
      if (recipientKey !== transfer.recipient_key) throw new Error("History pairing recipient does not match.");
      let credential: ProtectedHistory | "no_backup" = "no_backup";
      if (transfer.envelope) {
        const secret = await openPairingSecret(account, {
          pairing_id: transfer.request_id, public_key: transfer.recipient_key,
        }, local.historyPair, transfer.envelope, true);
        credential = await protect(deviceId, transfer.request_id, secret);
      }
      receipt = { requestId: transfer.request_id, credential, acknowledged: false };
      await saveReceipt(account, deviceId, receipt);
    }
    if (!receipt) return null;
    if (transfer) {
      try {
        await request(path + "/" + transfer.request_id + "/ack", "PUT", undefined, signal);
      } catch (error) {
        // A second tab may already have acknowledged the same persisted transfer.
        if (!(error instanceof BrowserAuthError && error.status === 404)) throw error;
        if (await request<ApprovedTransfer | null>(path, "GET", undefined, signal)) throw error;
      }
    }
    receipt = { ...receipt, acknowledged: true };
    await saveReceipt(account, deviceId, receipt);
  }
  if (receipt.credential === "no_backup") return receipt.credential;
  started();
  const secret = await reveal(deviceId, receipt.requestId, receipt.credential);
  const history = await PersonalHistory.recover(account, secret);
  await history.restore();
  return history;
}

async function saveReceipt(account: string, deviceId: string, receipt: NonNullable<
  Awaited<ReturnType<typeof localDevice>>["loginHistory"]
>): Promise<void> {
  await updateLocalDevice(account, (current) => {
    if (current.offer?.deviceId !== deviceId) throw new Error("This browser identity has changed.");
    if (current.loginHistory?.requestId === receipt.requestId && current.loginHistory.acknowledged) return current;
    return { ...current, loginHistory: receipt };
  });
}

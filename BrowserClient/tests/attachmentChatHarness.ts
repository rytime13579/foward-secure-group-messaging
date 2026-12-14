import { GroupChat } from "../src/chat/groupChat";
import { ClientSecurity } from "discord2-security-ts";
import { updateLocalDevice } from "../src/chat/browserAuth";
import { authorizeHistory, receiveApprovedHistory, setUpRootHistory } from "../src/chat/approvedHistory";
import { conversationTimeline } from "../src/chat/conversationTimeline";

const account = "test-attachment-account";
const device = "browser-test-attachment-device";
export const groupId = "5938deee-bbb4-4dca-9295-f4c0a885b1af";
export const sample = [0, 255, 128, 4, 0];
export const filename = "private-test-image.png";

async function chat() {
  return GroupChat.open(account, device);
}

export async function initialize() {
  await updateLocalDevice(account, (current) => {
    const security = new ClientSecurity(device, "Test account", current.seed);
    const [key] = security.generateKeyPackages();
    if (!key) throw new Error("Missing test package");
    return { ...current, offer: {
      deviceId: device, packageId: key.publicPackage.packageId,
      credential: key.publicPackage.credential, initPublicKey: key.publicPackage.initPublicKey,
      leafPublicKey: key.publicPackage.leafPublicKey, signingPublicKey: key.publicPackage.signingPublicKey,
      signature: key.publicPackage.signature, initPrivateKey: key.privatePackage.initPrivateKey,
      leafPrivateKey: key.privatePackage.leafPrivateKey,
    } };
  });
  await (await chat()).create("Attachment test", groupId);
}

export async function sendAttachment(abortAfterPart = false) {
  const controller = new AbortController();
  const file = new File([new Uint8Array(sample)], filename, { type: "image/png" });
  return (await chat()).sendAttachments(groupId, "A caption", [file], {
    signal: controller.signal,
    onProgress: (progress) => { if (abortAfterPart && progress.phase === "uploading") controller.abort(); },
  });
}

export async function sendText(text: string) {
  await (await chat()).send(groupId, text);
}

export async function pending() {
  return (await chat()).pendingAttachmentSends(groupId);
}

export async function resume(id: string) {
  return (await chat()).resumeAttachmentSend(id);
}

export async function cancel(id: string) {
  return (await chat()).cancelAttachmentSend(id);
}

export async function localData(): Promise<string> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const open = indexedDB.open("group-chat-messages", 1);
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
  try {
    return await new Promise<string>((resolve, reject) => {
      const request = db.transaction("chat").objectStore("chat").get(device);
      request.onsuccess = () => resolve(JSON.stringify(request.result));
      request.onerror = () => reject(request.error);
    });
  } finally {
    db.close();
  }
}

export async function download() {
  const service = await chat();
  const messages = (await service.sync()).groups.find(({ id }) => id === groupId)?.history;
  const descriptor = messages?.find(({ attachments }) => attachments?.length)?.attachments?.[0];
  if (!descriptor) throw new Error("Missing attachment");
  const output: number[] = [];
  await service.downloadAttachment(groupId, descriptor, (part) => { output.push(...part); });
  return { key: descriptor.key, output, range: [...await service.downloadAttachmentPart(groupId, descriptor, 0)] };
}

export async function backUpAndRestore() {
  const service = await chat();
  await service.unlockHistory("synthetic backup passphrase");
  await service.syncHistory();
  const secret = await service.historyRecoverySecret();
  const recovered = await chat();
  await recovered.recoverHistory(secret);
  const history = await recovered.syncHistory();
  return conversationTimeline({ id: groupId, history: [] }, history?.messages);
}

const replacement = "browser-test-approved-replacement";
export const loginRequest = "approved-history-test-request";

export async function replacementKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  await updateLocalDevice(account, (current) => {
    const [key] = new ClientSecurity(replacement, "Replacement", current.seed).generateKeyPackages();
    if (!key) throw new Error("Missing replacement package");
    return { ...current, historyPair: pair, historyRequestId: loginRequest, offer: {
      deviceId: replacement, packageId: key.publicPackage.packageId, credential: key.publicPackage.credential,
      initPublicKey: key.publicPackage.initPublicKey, leafPublicKey: key.publicPackage.leafPublicKey,
      signingPublicKey: key.publicPackage.signingPublicKey, signature: key.publicPackage.signature,
      initPrivateKey: key.privatePackage.initPrivateKey, leafPrivateKey: key.privatePackage.leafPrivateKey,
    } };
  });
  return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))));
}

export async function approveHistory(recipientKey: string) {
  await setUpRootHistory(account, device, "synthetic backup passphrase");
  return authorizeHistory(account, device, loginRequest, recipientKey);
}

export async function receiveHistory() {
  const history = await receiveApprovedHistory(account, replacement, new AbortController().signal, () => {});
  if (!history || history === "no_backup") throw new Error("Expected the approved history descriptor");
  return conversationTimeline({ id: groupId, history: [] }, history.messages);
}

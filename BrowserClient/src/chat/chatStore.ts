import { ManagedGroupState, RatchetTree, SenderRatchet } from "discord2-security-ts";
import type { TreeNode } from "discord2-security-ts";

function visit(node: TreeNode | null, action: (node: TreeNode) => void): void {
  if (node === null) return;
  action(node);
  visit(node.left, action);
  visit(node.right, action);
}

export function snapshot(state: ManagedGroupState) {
  const keys = new Map<number, Uint8Array>();
  visit(state.ratchetTree.root, (node) => keys.set(node.nodeIndex, node.publicKey));
  const ratchets: [number, Uint8Array, number][] = [];
  const leaves = Array.from(state.ratchetTree.iterLeaves());
  for (let index = 0; index < leaves.length; index++) {
    const ratchet = state.getSenderRatchet(index);
    if (ratchet) ratchets.push([index, ratchet.chainSecret, ratchet.nextGeneration]);
  }
  return {
    version: 1, groupId: state.groupId, title: state.title, epoch: state.epoch, ownLeafIndex: state.ownLeafIndex,
    keys, leaves: leaves.length, ratchets, transcriptHash: state.transcriptHash,
    privateTreeKeys: state.privateTreeKeysSnapshot(), epochSecrets: state.epochSecrets,
    memberSigningKeys: state.memberSigningKeys, policy: state.policy,
  };
}

export function restore(saved: ReturnType<typeof snapshot>): ManagedGroupState {
  if (saved.version !== 1) throw new Error("Unsupported local group state.");
  const tree = new RatchetTree();
  for (let index = 0; index < saved.leaves; index++) tree.insertLeaf(new Uint8Array());
  visit(tree.root, (node) => {
    const key = saved.keys.get(node.nodeIndex);
    if (key === undefined) throw new Error("Incomplete local group state.");
    node.publicKey = key;
  });
  return new ManagedGroupState({
    ...saved, ratchetTree: tree,
    senderRatchets: new Map(saved.ratchets.map(([index, secret, generation]) => [index, new SenderRatchet(secret, generation)])),
  });
}

export async function withChatStore<T, Result>(
  deviceId: string,
  initial: () => T,
  use: (data: T, save: (value: T) => Promise<void>, attachmentKey: () => Promise<CryptoKey>) => Promise<Result>,
): Promise<Result> {
  // Read inside the device lock so another tab cannot use a stale sender ratchet.
  return navigator.locks.request("group-chat:" + deviceId, async () => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const open = indexedDB.open("group-chat-messages", 1);
      open.onupgradeneeded = () => open.result.createObjectStore("chat");
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
    try {
      const data = await new Promise<T>((resolve, reject) => {
        const request = db.transaction("chat").objectStore("chat").get(deviceId);
        request.onsuccess = () => resolve((request.result as T | undefined) ?? initial());
        request.onerror = () => reject(request.error);
      });
      const put = (key: string, value: T | CryptoKey) => new Promise<void>((resolve, reject) => {
        const transaction = db.transaction("chat", "readwrite", { durability: "strict" });
        transaction.objectStore("chat").put(value, key);
        transaction.oncomplete = () => resolve();
        transaction.onabort = () => reject(transaction.error ?? new Error("Could not save browser chat."));
      });
      const keyId = "attachment-key:" + deviceId;
      let key: Promise<CryptoKey> | undefined;
      async function loadKey(): Promise<CryptoKey> {
        const existing = await new Promise<CryptoKey | undefined>((resolve, reject) => {
          const request = db.transaction("chat").objectStore("chat").get(keyId);
          request.onsuccess = () => resolve(request.result as CryptoKey | undefined);
          request.onerror = () => reject(request.error);
        });
        if (existing) return existing;
        const generated = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
        await put(keyId, generated);
        return generated;
      }
      return await use(data, (value) => put(deviceId, value), () => key ??= loadKey());
    } finally {
      db.close();
    }
  });
}

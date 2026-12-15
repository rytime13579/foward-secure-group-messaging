import { bytesToHex, fromPythonHex } from "./internal/bytes.ts";
import type { Bytes } from "./internal/bytes.ts";
import { encodePythonJson, isJsonObject, parsePythonJson } from "./internal/pythonJson.ts";
import { PublicKeyPackage } from "./models/keyModels/keyPackage.ts";
import type { SignedCommit } from "./models/keyModels/protocols/commit.ts";
import { Proposal } from "./models/keyModels/protocols/proposal.ts";
import type { Welcome } from "./models/keyModels/protocols/welcome.ts";

function object(value: unknown): Record<string, unknown> {
  if (!isJsonObject(value)) throw new Error("Invalid membership object.");
  return value;
}

function array(value: unknown): readonly unknown[] {
  if (!Array.isArray(value)) throw new Error("Invalid membership array.");
  return value;
}

function text(value: unknown): string {
  if (typeof value !== "string" || !value || value.includes("\x00")) throw new Error("Invalid membership text.");
  return value;
}

function index(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new Error("Invalid membership index.");
  return value;
}

function binary(value: unknown, length?: number): Bytes {
  if (typeof value !== "string" || !value || value.length % 2 || /[^0-9a-f]/.test(value)
      || (length !== undefined && value.length !== length * 2)) {
    throw new Error("Invalid membership key or payload encoding.");
  }
  return fromPythonHex(value);
}

function document(blob: Uint8Array): Record<string, unknown> {
  try {
    const value = object(parsePythonJson(blob, true));
    if (value.version === 1) return value;
  } catch {
    // Omit parser diagnostics, which may contain input data.
  }
  throw new Error("Invalid or unsupported membership encoding.");
}

/** Encode the version 1 membership artifact carried by the chat service. */
export function encodeCommit(commit: SignedCommit): Bytes {
  const [proposal] = commit.proposals;
  if (!proposal || commit.proposals.length !== 1) throw new Error("Expected one membership proposal.");
  const key = proposal.invitee;
  return encodePythonJson({
    version: 1, group_id: commit.groupId, epoch: commit.epoch, sender: commit.senderLeafIndex,
    action: proposal.action, target: proposal.targetLeafIndex,
    package: key === null ? null : {
      id: key.packageId, credential: bytesToHex(key.credential), init: bytesToHex(key.initPublicKey),
      leaf: bytesToHex(key.leafPublicKey), signing: bytesToHex(key.signingPublicKey), signature: bytesToHex(key.signature),
    },
    leaf: bytesToHex(commit.updatePath.leafPublicKey),
    nodes: commit.updatePath.nodes.map((node) => ({
      index: node.nodeIndex, key: bytesToHex(node.publicKey),
      encrypted: Array.from(node.encryptedPathSecrets, ([recipient, secret]) => [recipient, bytesToHex(secret)]),
    })),
    tag: bytesToHex(commit.confirmationTag), signature: bytesToHex(commit.signature),
  });
}

/** Decode an artifact. The caller must authenticate the decoded commit in its group context. */
export function decodeCommit(blob: Uint8Array): SignedCommit {
  const doc = document(blob);
  const groupId = text(doc.group_id);
  const epoch = index(doc.epoch);
  const sender = index(doc.sender);
  const action = doc.action;
  if (action !== "add" && action !== "remove" && action !== "rotate") throw new Error("Unsupported membership commit action.");
  let invitee: PublicKeyPackage | null = null;
  if (doc.package != null) {
    const key = object(doc.package);
    invitee = new PublicKeyPackage(text(key.id), binary(key.credential), binary(key.init),
      binary(key.leaf), binary(key.signing), binary(key.signature));
  }
  const target = Array.isArray(doc.target) ? array(doc.target).map(index) : doc.target == null ? null : index(doc.target);
  const proposals = [new Proposal(groupId, epoch, sender, action, invitee, target)];
  const nodes = array(doc.nodes).map((item) => {
    const node = object(item);
    const secrets = new Map<number, Bytes>();
    for (const entry of array(node.encrypted)) {
      const pair = array(entry);
      if (pair.length !== 2) throw new Error("Invalid encrypted path entries.");
      const recipient = index(pair[0]);
      if (secrets.has(recipient)) throw new Error("Invalid encrypted path entries.");
      secrets.set(recipient, binary(pair[1]));
    }
    return { nodeIndex: index(node.index), publicKey: binary(node.key, 32), encryptedPathSecrets: secrets };
  });
  return {
    groupId, epoch, senderLeafIndex: sender, proposals,
    updatePath: { leafPublicKey: binary(doc.leaf, 32), nodes },
    confirmationTag: binary(doc.tag, 32), signature: binary(doc.signature, 64),
  };
}

export function encodeWelcome(welcome: Welcome): Bytes {
  return encodePythonJson({
    version: 1, package_id: welcome.packageId, secrets: bytesToHex(welcome.encryptedGroupSecrets),
    info: bytesToHex(welcome.encryptedGroupInfo),
  });
}

/** Decode an artifact for authenticated Welcome processing by ClientSecurity. */
export function decodeWelcome(blob: Uint8Array): Welcome {
  const doc = document(blob);
  return { packageId: text(doc.package_id), encryptedGroupSecrets: binary(doc.secrets), encryptedGroupInfo: binary(doc.info) };
}

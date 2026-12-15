import {
  decodeCommit as decodeCommitBytes, decodeWelcome as decodeWelcomeBytes,
  encodeCommit as encodeCommitBytes, encodeWelcome as encodeWelcomeBytes, PublicKeyPackage,
} from "discord2-security-ts";
import type { SignedCommit, Welcome } from "discord2-security-ts";

export function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function unbase64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (byte) => byte.charCodeAt(0));
}

export function encodePackage(key: PublicKeyPackage) {
  return {
    package_id: key.packageId, credential: base64(key.credential),
    init_public_key: base64(key.initPublicKey), leaf_public_key: base64(key.leafPublicKey),
    signing_public_key: base64(key.signingPublicKey), signature: base64(key.signature),
  };
}

export function decodePackage(key: ReturnType<typeof encodePackage>): PublicKeyPackage {
  return new PublicKeyPackage(key.package_id, unbase64(key.credential), unbase64(key.init_public_key),
    unbase64(key.leaf_public_key), unbase64(key.signing_public_key), unbase64(key.signature));
}

export function encodeCommit(commit: SignedCommit): string {
  return base64(encodeCommitBytes(commit));
}

export function decodeCommit(payload: string): SignedCommit {
  return decodeCommitBytes(unbase64(payload));
}

export function encodeWelcome(welcome: Welcome): string {
  return base64(encodeWelcomeBytes(welcome));
}

export function decodeWelcome(payload: string): Welcome {
  return decodeWelcomeBytes(unbase64(payload));
}

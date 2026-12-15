import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { expand, hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import type { Bytes } from "./bytes.ts";

export { sha256 };

export class InvalidSignature extends Error {}
export class InvalidAuthenticationTag extends Error {}

export function expandSha256(secret: Bytes, info: Bytes, length: number): Bytes {
  return expand(sha256, secret, info, length);
}

export function hkdfSha256(input: Bytes, salt: Bytes, info: Bytes, length: number): Bytes {
  return hkdf(sha256, input, salt, info, length);
}

export function hmacSha256(key: Bytes, data: Bytes): Bytes {
  return hmac(sha256, key, data);
}

export function randomBytes(length: number): Bytes {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

export function ed25519PublicKey(seed: Bytes): Bytes {
  return ed25519.getPublicKey(seed);
}

export function signEd25519(seed: Bytes, data: Bytes): Bytes {
  return ed25519.sign(data, seed);
}

export function verifyEd25519(key: Bytes, signature: Bytes, data: Bytes): boolean {
  if (key.length !== 32) throw new RangeError("Expected a 32-byte Ed25519 public key.");
  if (signature.length !== 64) return false;
  // Require canonical, nonidentity prime-order points before verifying.
  for (const encoded of [key, signature.subarray(0, 32)]) {
    try {
      const point = ed25519.Point.fromBytes(encoded, false);
      if (point.is0() || !point.isTorsionFree()) return false;
    } catch {
      return false;
    }
  }
  return ed25519.verify(signature, data, key, { zip215: false });
}

export function x25519PublicKey(privateKey: Bytes): Bytes {
  return x25519.getPublicKey(privateKey);
}

export function generateX25519PrivateKey(): Bytes {
  // Match cryptography's generated raw encoding. Imported keys keep their original bytes.
  const key = randomBytes(32);
  key[0] = key[0]! & 248;
  key[31] = (key[31]! & 127) | 64;
  return key;
}

export function x25519SharedSecret(privateKey: Bytes, publicKey: Bytes): Bytes {
  return x25519.getSharedSecret(privateKey, publicKey);
}

export function encryptAes128Gcm(key: Bytes, nonce: Bytes, plaintext: Bytes, aad: Bytes): Bytes {
  if (key.length !== 16) throw new RangeError("Expected an AES-128 key.");
  return gcm(key, nonce, aad).encrypt(plaintext);
}

export function decryptAes128Gcm(key: Bytes, nonce: Bytes, ciphertext: Bytes, aad: Bytes): Bytes {
  if (key.length !== 16) throw new RangeError("Expected an AES-128 key.");
  const cipher = gcm(key, nonce, aad);
  try {
    return cipher.decrypt(ciphertext);
  } catch {
    throw new InvalidAuthenticationTag("Invalid AES-GCM authentication tag.");
  }
}

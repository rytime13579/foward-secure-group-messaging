import { concatBytes, utf8 } from "./internal/bytes.ts";
import type { Bytes } from "./internal/bytes.ts";
import { sha256 } from "./internal/crypto.ts";
import { encodeContext, genesisTranscriptHash, verifyCommitSignature } from "./internal/groupServices/groupServiceHelpers/commitCodec.ts";
import { verifyPackage } from "./internal/groupServices/keyServices/keyPackageService.ts";
import type { GroupPolicy } from "./models/groupModels/groupPolicy.ts";
import type { PublicKeyPackage } from "./models/keyModels/keyPackage.ts";
import type { SignedCommit } from "./models/keyModels/protocols/commit.ts";

export class ServerSecurity {
  static verifyKeyPackage(
    package_: PublicKeyPackage, expectedUserId: string, expectedSigningKey: Bytes,
  ): boolean {
    return verifyPackage(package_, { credential: utf8(expectedUserId), signingPublicKey: expectedSigningKey });
  }

  static genesisTranscriptHash(groupId: string, title: string, leafKey: Bytes, signingKey: Bytes, policy: GroupPolicy): Bytes {
    if (leafKey.length !== 32 || signingKey.length !== 32) throw new Error("Genesis leaf and signing keys must be 32 bytes.");
    return genesisTranscriptHash(groupId, title, leafKey, signingKey, policy);
  }

  /** Verify the signature and policy. The caller supplies the expected signing key and transcript. */
  static verifyCommit(commit: SignedCommit, policy: GroupPolicy, transcriptHash: Bytes, expectedSigningKey: Bytes): Bytes | null {
    if (transcriptHash.length !== 32) return null;
    try {
      const context = encodeContext({ groupId: commit.groupId, epoch: commit.epoch, transcriptHash, policy });
      const body = verifyCommitSignature(context, commit, expectedSigningKey, policy);
      return sha256(concatBytes(body, commit.confirmationTag));
    } catch {
      return null;
    }
  }
}

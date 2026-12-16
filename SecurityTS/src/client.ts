import { equalBytes, utf8 } from "./internal/bytes.ts";
import type { Bytes } from "./internal/bytes.ts";
import { voiceSigningBytes } from "./voice.ts";
import type { VoiceSignal } from "./voice.ts";
import { ed25519PublicKey, signEd25519 } from "./internal/crypto.ts";
import { GroupService } from "./internal/groupServices/groupService.ts";
import { WelcomeService } from "./internal/groupServices/groupServiceHelpers/welcomeService.ts";
import type { WelcomeContext } from "./internal/groupServices/groupServiceHelpers/welcomeService.ts";
import { generatePackages, verifyPackage } from "./internal/groupServices/keyServices/keyPackageService.ts";
import type { TrustedIdentity } from "./internal/groupServices/keyServices/keyPackageService.ts";
import { MessageService } from "./internal/messageServices/messageService.ts";
import type { AddMemberResult } from "./models/groupModels/addMemberResult.ts";
import type { EpochRotationResult } from "./models/groupModels/epochRotationResult.ts";
import type { GroupPolicy } from "./models/groupModels/groupPolicy.ts";
import { copyForMembership, copyForMessage } from "./models/groupModels/managedGroupState.ts";
import type { ManagedGroupState } from "./models/groupModels/managedGroupState.ts";
import type { RemoveMemberResult } from "./models/groupModels/removeMemberResult.ts";
import { PublicKeyPackage } from "./models/keyModels/keyPackage.ts";
import type { PrivateKeyPackage } from "./models/keyModels/keyPackage.ts";
import type { ApplicationMessage } from "./models/keyModels/protocols/applicationMessage.ts";
import type { SignedCommit } from "./models/keyModels/protocols/commit.ts";
import type { Welcome } from "./models/keyModels/protocols/welcome.ts";
import { User } from "./models/user.ts";

export interface GeneratedKeyPackage {
  readonly publicPackage: PublicKeyPackage;
  readonly privatePackage: PrivateKeyPackage;
}

export interface EncryptedMessage {
  readonly envelope: ApplicationMessage;
  readonly state: ManagedGroupState;
}

export interface DecryptedMessage {
  readonly senderLeafIndex: number;
  readonly plaintext: string;
  readonly state: ManagedGroupState;
}

declare const stageBrand: unique symbol;

/** A verified remote transition. Pass it to mergeCommit once. */
export interface StagedCommit {
  readonly [stageBrand]: true;
}

type CommitBase = readonly [groupId: string, epoch: number, transcriptHash: Bytes, ownLeafIndex: number, epochMessageCount: number, policy: GroupPolicy];

interface PendingCommit {
  readonly base: CommitBase;
  updated: ManagedGroupState | undefined;
}

const pendingCommits = new WeakMap<StagedCommit, PendingCommit>();

function commitBase(group: ManagedGroupState): CommitBase {
  return [group.groupId, group.epoch, new Uint8Array(group.transcriptHash), group.ownLeafIndex, group.epochMessageCount, group.policy];
}

function matchesBase(group: ManagedGroupState, [groupId, epoch, transcriptHash, leafIndex, count, policy]: CommitBase): boolean {
  return group.groupId === groupId && group.epoch === epoch && equalBytes(group.transcriptHash, transcriptHash)
    && group.ownLeafIndex === leafIndex && group.epochMessageCount === count && group.policy === policy;
}

function snapshotPackage(package_: PublicKeyPackage): PublicKeyPackage {
  return new PublicKeyPackage(
    package_.packageId, new Uint8Array(package_.credential), new Uint8Array(package_.initPublicKey),
    new Uint8Array(package_.leafPublicKey), new Uint8Array(package_.signingPublicKey), new Uint8Array(package_.signature),
  );
}

function snapshotCommit(commit: SignedCommit): SignedCommit {
  // Copy each input before HPKE can yield. Do not run Proposal's constructor
  // here: the group service validates proposals after checking the Commit scope.
  return {
    ...commit,
    confirmationTag: new Uint8Array(commit.confirmationTag),
    signature: new Uint8Array(commit.signature),
    proposals: commit.proposals.map((proposal) => ({
      ...proposal, targetLeafIndex: Array.isArray(proposal.targetLeafIndex) ? [...proposal.targetLeafIndex] : proposal.targetLeafIndex,
      invitee: proposal.invitee instanceof PublicKeyPackage ? snapshotPackage(proposal.invitee) : proposal.invitee,
    })),
    updatePath: {
      leafPublicKey: new Uint8Array(commit.updatePath.leafPublicKey),
      nodes: commit.updatePath.nodes.map((node) => ({
        ...node, publicKey: new Uint8Array(node.publicKey),
        encryptedPathSecrets: new Map(Array.from(node.encryptedPathSecrets, ([index, secret]) => [index, new Uint8Array(secret)])),
      })),
    },
  };
}

function snapshotIdentity(identity: TrustedIdentity): TrustedIdentity {
  return { credential: new Uint8Array(identity.credential), signingPublicKey: new Uint8Array(identity.signingPublicKey) };
}

/** Prepare protocol results for persistence by the caller. */
export class ClientSecurity {
  #userId: string;
  #displayName: string;
  #signingSeed: Bytes;
  #groups = new GroupService();
  #welcomes = new WelcomeService();
  #messages = new MessageService();

  constructor(userId: string, displayName: string, signingPrivateKey: Bytes) {
    if (!(signingPrivateKey instanceof Uint8Array) || signingPrivateKey.length !== 32) {
      throw new Error("The saved account signing key is invalid.");
    }
    this.#userId = userId;
    this.#displayName = displayName;
    this.#signingSeed = new Uint8Array(signingPrivateKey);
  }

  get signingPublicKey(): Bytes {
    return ed25519PublicKey(this.#signingSeed);
  }

  #user(): User {
    return new User(this.#userId, this.#displayName, this.#signingSeed);
  }

  signVoiceSignal(signal: VoiceSignal): Bytes {
    if (signal.context.sender_device_id !== this.#userId) throw new Error("Cannot sign for a different device");
    return signEd25519(this.#signingSeed, voiceSigningBytes(signal));
  }

  generateKeyPackages(count = 1): GeneratedKeyPackage[] {
    const user = this.#user();
    return generatePackages(user, utf8(user.userId), count).map((publicPackage) => Object.freeze({
      publicPackage, privatePackage: user.privatePackages.get(publicPackage.packageId)!,
    }));
  }

  static verifyKeyPackage(package_: PublicKeyPackage, expectedIdentity: TrustedIdentity): boolean {
    return verifyPackage(package_, expectedIdentity);
  }

  createGroup(groupId: string, title: string): ManagedGroupState {
    return this.#groups.createGroup(this.#user(), title, groupId);
  }

  async addMember(group: ManagedGroupState, package_: PublicKeyPackage, expectedIdentity: TrustedIdentity): Promise<AddMemberResult> {
    return this.#groups.addMember(this.#user(), copyForMembership(group), snapshotPackage(package_), snapshotIdentity(expectedIdentity));
  }

  async removeMember(group: ManagedGroupState, leafIndex: number | readonly number[]): Promise<RemoveMemberResult> {
    return this.#groups.removeMember(this.#user(), copyForMembership(group), leafIndex);
  }

  async rotateEpoch(group: ManagedGroupState): Promise<EpochRotationResult> {
    return this.#groups.rotateEpoch(this.#user(), copyForMembership(group));
  }

  #checkLocalLeaf(group: ManagedGroupState): void {
    if (!equalBytes(group.requireActiveSigningKey(group.ownLeafIndex), this.signingPublicKey)) {
      throw new Error("The group state does not belong to this device identity.");
    }
  }

  async processCommit(group: ManagedGroupState, commit: SignedCommit): Promise<StagedCommit> {
    this.#checkLocalLeaf(group);
    if (!(commit?.signature instanceof Uint8Array)) throw new Error("Expected a signed Commit.");
    const base = commitBase(group);
    const verified = await this.#groups.applyCommit(copyForMembership(group), snapshotCommit(commit));
    const stage = Object.freeze({}) as StagedCommit;
    pendingCommits.set(stage, { base, updated: verified });
    return stage;
  }

  mergeCommit(group: ManagedGroupState, stagedCommit: StagedCommit): ManagedGroupState {
    this.#checkLocalLeaf(group);
    const pending = pendingCommits.get(stagedCommit);
    if (pending === undefined) throw new Error("Invalid staged Commit.");
    const { updated } = pending;
    if (updated === undefined) throw new Error("The staged Commit has already been merged.");
    if (!matchesBase(group, pending.base) || updated.groupId !== group.groupId
        || updated.epoch !== group.epoch + 1 || updated.ownLeafIndex !== group.ownLeafIndex) {
      throw new Error("The staged Commit does not match the current group state.");
    }
    pending.updated = undefined;
    return updated;
  }

  verifyRemoval(group: ManagedGroupState, commit: SignedCommit): void {
    this.#checkLocalLeaf(group);
    this.#groups.verifyRemoval(group, commit);
  }

  async joinGroup(
    welcome: Welcome, privateKeyPackage: PrivateKeyPackage, expectedInviter: TrustedIdentity, expected?: WelcomeContext,
  ): Promise<ManagedGroupState> {
    return this.#welcomes.openWelcome(this.#user(), privateKeyPackage, {
      packageId: welcome.packageId,
      encryptedGroupSecrets: new Uint8Array(welcome.encryptedGroupSecrets),
      encryptedGroupInfo: new Uint8Array(welcome.encryptedGroupInfo),
    }, snapshotIdentity(expectedInviter), expected === undefined ? undefined : { ...expected });
  }

  encryptMessage(group: ManagedGroupState, plaintext: string): EncryptedMessage {
    const state = copyForMessage(group);
    const envelope = this.#messages.encrypt(this.#user(), state, plaintext);
    return Object.freeze({ envelope, state });
  }

  decryptMessage(group: ManagedGroupState, envelope: ApplicationMessage): DecryptedMessage {
    this.#checkLocalLeaf(group);
    const state = copyForMessage(group);
    const [senderLeafIndex, plaintext] = this.#messages.decryptWithSender(state, envelope);
    return Object.freeze({ senderLeafIndex, plaintext, state });
  }
}

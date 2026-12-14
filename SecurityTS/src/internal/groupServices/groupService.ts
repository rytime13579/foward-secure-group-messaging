import { concatBytes, equalBytes } from "../bytes.ts";
import type { Bytes } from "../bytes.ts";
import { generateX25519PrivateKey, hmacSha256, randomBytes, sha256, signEd25519, x25519PublicKey } from "../crypto.ts";
import { ManagedGroupState } from "../../models/groupModels/managedGroupState.ts";
import { requireInitSecret } from "../../models/groupModels/groupState.ts";
import type { EpochSecrets } from "../../models/groupModels/groupState.ts";
import { blankLeaf, copyTree, RatchetTree, treeNodes } from "../../models/groupModels/ratchetTree.ts";
import type { AddMemberResult } from "../../models/groupModels/addMemberResult.ts";
import { requireCommitter } from "../../models/groupModels/groupPolicy.ts";
import type { GroupPolicy } from "../../models/groupModels/groupPolicy.ts";
import type { RemoveMemberResult } from "../../models/groupModels/removeMemberResult.ts";
import type { EpochRotationResult } from "../../models/groupModels/epochRotationResult.ts";
import type { PublicKeyPackage } from "../../models/keyModels/keyPackage.ts";
import type { Commit, SignedCommit } from "../../models/keyModels/protocols/commit.ts";
import { Proposal, removalTargets } from "../../models/keyModels/protocols/proposal.ts";
import type { Welcome } from "../../models/keyModels/protocols/welcome.ts";
import type { User } from "../../models/user.ts";
import { encodeBody, encodeContext, genesisTranscriptHash, verifyCommitSignature } from "./groupServiceHelpers/commitCodec.ts";
import { deriveEpochSecrets, deriveNextSeed } from "./groupServiceHelpers/epochKeySchedule.ts";
import { WelcomeService } from "./groupServiceHelpers/welcomeService.ts";
import { consumePackage, verifyPackage } from "./keyServices/keyPackageService.ts";
import type { TrustedIdentity } from "./keyServices/keyPackageService.ts";
import { TreeKeyService } from "./keyServices/treeKeyService.ts";
import type { TreeUpdateSecrets } from "./keyServices/treeKeyService.ts";

function stageAdd(state: ManagedGroupState, invitee: PublicKeyPackage): RatchetTree {
  if (state.memberSigningKeys.some((key) => key !== null && equalBytes(key, invitee.signingPublicKey))) {
    throw new Error("This signing identity is already in the group.");
  }
  const tree = copyTree(state.ratchetTree);
  tree.insertLeaf(invitee.leafPublicKey);
  return tree;
}

function stageRemove(state: ManagedGroupState, targets: readonly number[]): readonly [RatchetTree, (Bytes | null)[]] {
  const tree = copyTree(state.ratchetTree);
  const roster = [...state.memberSigningKeys];
  for (const target of targets) {
    state.requireActiveSigningKey(target);
    blankLeaf(tree, target);
    roster[target] = null;
  }
  return [tree, roster];
}

function finish(
  state: ManagedGroupState, tree: RatchetTree, commit: Commit, roster: readonly (Bytes | null)[],
  update: TreeUpdateSecrets, secrets: EpochSecrets, body: Bytes,
): ManagedGroupState {
  const nodes = new Map(Array.from(treeNodes(tree), (node) => [node.nodeIndex, node]));
  tree.getLeaf(commit.senderLeafIndex).publicKey = commit.updatePath.leafPublicKey;
  for (const entry of commit.updatePath.nodes) nodes.get(entry.nodeIndex)!.publicKey = entry.publicKey;

  const keys = new Map<number, Bytes>();
  for (const [index, key] of state.privateTreeKeysSnapshot()) {
    const node = nodes.get(index);
    if (node && equalBytes(node.publicKey, x25519PublicKey(key))) keys.set(index, key);
  }
  for (const [index, key] of update.privateTreeKeys) keys.set(index, key);
  return new ManagedGroupState({
    groupId: state.groupId, title: state.title, epoch: state.epoch + 1, ownLeafIndex: state.ownLeafIndex,
    ratchetTree: tree, privateTreeKeys: keys, epochSecrets: secrets, memberSigningKeys: roster,
    transcriptHash: sha256(concatBytes(body, commit.confirmationTag)),
    policy: state.policy,
  });
}

/** Coordinates the internal protocol operations. Persistence belongs to the caller. */
export class GroupService {
  #treeKeys = new TreeKeyService();
  #welcomes = new WelcomeService();

  createGroup(creator: User, title: string, groupId = globalThis.crypto.randomUUID().replaceAll("-", ""), policy: GroupPolicy = "equal-member"): ManagedGroupState {
    const leafKey = generateX25519PrivateKey();
    const leafPublicKey = x25519PublicKey(leafKey);
    const signingKey = creator.signingPublicKey;
    const tree = new RatchetTree();
    tree.insertLeaf(leafPublicKey);
    const state = new ManagedGroupState({
      groupId, title, epoch: 0, ownLeafIndex: 0, ratchetTree: tree, privateTreeKeys: new Map([[0, leafKey]]),
      epochSecrets: deriveEpochSecrets(randomBytes(32)), memberSigningKeys: [signingKey],
      transcriptHash: genesisTranscriptHash(groupId, title, leafPublicKey, signingKey, policy), policy,
    });
    creator.groups.set(groupId, state);
    return state;
  }

  async addMember(user: User, state: ManagedGroupState, invitee: PublicKeyPackage, expected: TrustedIdentity): Promise<AddMemberResult> {
    this.#requireLocalCommitter(user, state, "add");
    if (!verifyPackage(invitee, expected)) throw new Error("The invitee's key package failed verification.");
    const tree = stageAdd(state, invitee);
    const roster = [...state.memberSigningKeys, invitee.signingPublicKey];
    const staged = await this.#buildCommit(user, state, tree, roster, "add", invitee, null);
    const welcome = await this.#welcomes.buildWelcome(user, invitee, staged.state, staged.seed);
    return { commit: staged.commit, state: staged.state, welcome };
  }

  async rotateEpoch(user: User, state: ManagedGroupState): Promise<EpochRotationResult> {
    this.#requireLocalCommitter(user, state, "rotate");
    if (!state.rotationDue) throw new Error("The epoch message limit has not been reached.");
    const { commit, state: updated } = await this.#buildCommit(
      user, state, copyTree(state.ratchetTree), state.memberSigningKeys, "rotate", null, null,
    );
    return { commit, state: updated };
  }

  async removeMember(user: User, state: ManagedGroupState, leafIndex: number | readonly number[]): Promise<RemoveMemberResult> {
    const target = typeof leafIndex === "number" ? leafIndex : [...leafIndex];
    this.#requireLocalCommitter(user, state, "remove", target);
    const [tree, roster] = stageRemove(state, removalTargets(target));
    const { commit, state: updated } = await this.#buildCommit(user, state, tree, roster, "remove", null, target);
    return { commit, state: updated };
  }

  #requireLocalCommitter(user: User, state: ManagedGroupState, action: string, target: number | readonly number[] | null = null): void {
    const sender = state.ownLeafIndex;
    if (!equalBytes(user.signingPublicKey, state.requireActiveSigningKey(sender))) {
      throw new Error("The committer does not own this group state.");
    }
    requireCommitter(state.policy, sender, action, target);
  }

  async #buildCommit(
    user: User, state: ManagedGroupState, tree: RatchetTree, roster: readonly (Bytes | null)[],
    action: "add" | "remove" | "rotate", invitee: PublicKeyPackage | null, target: number | readonly number[] | null,
  ) {
    const context = encodeContext(state);
    const built = await this.#treeKeys.buildUpdate(state, tree, context);
    const { groupId, epoch, ownLeafIndex: senderLeafIndex } = state;
    const unsigned: Commit = {
      groupId, epoch, senderLeafIndex,
      proposals: [new Proposal(groupId, epoch, senderLeafIndex, action, invitee, target)],
      updatePath: built.updatePath, confirmationTag: new Uint8Array(),
    };
    const body = encodeBody(context, unsigned, invitee ?? undefined);
    const seed = deriveNextSeed(requireInitSecret(state), built.secrets.commitSecret, body);
    const secrets = deriveEpochSecrets(seed);
    const confirmationTag = hmacSha256(secrets.confirmationKey, body);
    const signature = signEd25519(user.signingSeed, concatBytes(body, confirmationTag));
    const commit: SignedCommit = { ...unsigned, confirmationTag, signature };
    return { commit, seed, state: finish(state, tree, commit, roster, built.secrets, secrets, body) };
  }

  #verifyRemoteCommit(state: ManagedGroupState, commit: Commit | SignedCommit, context: Bytes): Bytes {
    if (!("signature" in commit) || !(commit.signature instanceof Uint8Array)) throw new Error("Expected a signed Commit.");
    if (commit.groupId !== state.groupId || commit.epoch !== state.epoch) throw new Error("Commit group or epoch mismatch.");
    const sender = commit.senderLeafIndex;
    if (!Number.isSafeInteger(sender) || sender === state.ownLeafIndex) throw new Error("Invalid remote committer.");
    const senderKey = state.requireActiveSigningKey(sender);
    return verifyCommitSignature(context, commit as SignedCommit, senderKey, state.policy);
  }

  verifyRemoval(state: ManagedGroupState, commit: SignedCommit): void {
    this.#verifyRemoteCommit(state, commit, encodeContext(state));
    const proposal = commit.proposals[0]!;
    if (proposal.action !== "remove" || !removalTargets(proposal.targetLeafIndex).includes(state.ownLeafIndex)) {
      throw new Error("The Commit does not remove this device.");
    }
  }

  async applyCommit(state: ManagedGroupState, commit: Commit | SignedCommit): Promise<ManagedGroupState> {
    const sender = commit.senderLeafIndex;
    const context = encodeContext(state);
    const body = this.#verifyRemoteCommit(state, commit, context);
    const proposal = commit.proposals[0]!;
    let tree: RatchetTree;
    let roster: readonly (Bytes | null)[];
    if (proposal.action === "add") {
      const invitee = proposal.invitee;
      if (invitee === null) throw new Error("The Add proposal is missing its invitee.");
      if (!verifyPackage(invitee, { credential: invitee.credential, signingPublicKey: invitee.signingPublicKey })) {
        throw new Error("Invalid key package in the Add proposal.");
      }
      tree = stageAdd(state, invitee);
      roster = [...state.memberSigningKeys, invitee.signingPublicKey];
    } else if (proposal.action === "remove") {
      const targets = removalTargets(proposal.targetLeafIndex);
      if (targets.includes(state.ownLeafIndex)) throw new Error("The removed member cannot advance to the next epoch.");
      [tree, roster] = stageRemove(state, targets);
    } else if (proposal.action === "rotate") {
      if (!state.rotationDue) throw new Error("Process the remaining epoch messages before rotating.");
      tree = copyTree(state.ratchetTree);
      roster = state.memberSigningKeys;
    } else {
      throw new Error("Unsupported membership action: " + proposal.action + ".");
    }

    const update = await this.#treeKeys.processUpdates(state, tree, sender, commit.updatePath, context);
    const seed = deriveNextSeed(requireInitSecret(state), update.commitSecret, body);
    const secrets = deriveEpochSecrets(seed);
    if (!equalBytes(commit.confirmationTag, hmacSha256(secrets.confirmationKey, body))) throw new Error("Commit confirmation failed.");
    return finish(state, tree, commit, roster, update, secrets, body);
  }

  async acceptWelcome(user: User, welcome: Welcome, inviter: TrustedIdentity): Promise<ManagedGroupState> {
    const package_ = user.privatePackages.get(welcome.packageId);
    if (package_ === undefined) throw new Error("Unknown private key package: " + welcome.packageId);
    const state = await this.#welcomes.openWelcome(user, package_, welcome, inviter);
    consumePackage(user, welcome.packageId);
    user.groups.set(state.groupId, state);
    return state;
  }
}

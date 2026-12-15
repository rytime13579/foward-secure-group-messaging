import assert from "node:assert/strict";
import { test } from "node:test";
import { bytesToHex, concatBytes, decodeUtf8, utf8 } from "../src/internal/bytes.ts";
import { decryptAes128Gcm, ed25519PublicKey, hmacSha256, sha256, signEd25519, x25519PublicKey, x25519SharedSecret } from "../src/internal/crypto.ts";
import { openHpke, sealHpke } from "../src/internal/hpke.ts";
import { parsePythonJsonBytes } from "../src/internal/pythonJson.ts";
import { encodeContext, encodeBody, genesisTranscriptHash } from "../src/internal/groupServices/groupServiceHelpers/commitCodec.ts";
import { deriveEpochSecrets, deriveNextSeed } from "../src/internal/groupServices/groupServiceHelpers/epochKeySchedule.ts";
import { encodeWelcomeInfo, welcomeContext, WelcomeService } from "../src/internal/groupServices/groupServiceHelpers/welcomeService.ts";
import { expandTreeSecret, treeHpkeInfo, TreeKeyService } from "../src/internal/groupServices/keyServices/treeKeyService.ts";
import { advanceRatchet, applicationContext, initialRatchet, MessageService, sealEnvelope, senderData } from "../src/internal/messageServices/messageService.ts";
import { SenderRatchet } from "../src/models/groupModels/groupState.ts";
import { PublicKeyPackage } from "../src/models/keyModels/keyPackage.ts";
import type { Commit } from "../src/models/keyModels/protocols/commit.ts";
import { Proposal } from "../src/models/keyModels/protocols/proposal.ts";
import { applicationMessage, groupState, hex, participants, vector } from "./vectors.ts";

function commitFixture(action: "add" | "remove" | "rotate"): Commit {
  const { publicPackage } = participants();
  return {
    groupId: vector.groupId, epoch: 0, senderLeafIndex: 0,
    proposals: [new Proposal(vector.groupId, 0, 0, action,
      action === "add" ? publicPackage : null, action === "remove" ? 2 : null)],
    updatePath: {
      leafPublicKey: hex(vector.bobLeafPublic),
      nodes: [{ nodeIndex: 1, publicKey: hex("05"), encryptedPathSecrets: new Map([
        [2, hex("02")], [10, hex("0a")], [1, hex("01")],
      ]) }],
    },
    confirmationTag: new Uint8Array(),
  };
}

test("matches Python raw key formats, key package bytes, and signature", () => {
  const { publicPackage } = participants();
  assert.deepEqual(ed25519PublicKey(hex(vector.bobSeed)), hex(vector.bobSigning));
  assert.deepEqual(x25519PublicKey(hex(vector.bobInit)), hex(vector.bobInitPublic));
  assert.deepEqual(x25519PublicKey(hex(vector.bobLeaf)), hex(vector.bobLeafPublic));
  assert.deepEqual(x25519SharedSecret(hex(vector.bobInit), x25519PublicKey(hex(vector.aliceLeaf))), hex(vector.sharedSecret));
  assert.deepEqual(publicPackage.serializeUnsigned(), hex(vector.packageUnsigned));
  assert.deepEqual(signEd25519(hex(vector.bobSeed), publicPackage.serializeUnsigned()), hex(vector.packageSignature));
});

for (const action of ["add", "remove", "rotate"] as const) {
  test("matches Python Commit signed bytes for " + action, () => {
    const founder = groupState(0);
    assert.deepEqual(genesisTranscriptHash(founder.groupId, founder.title, founder.ratchetTree.getLeaf(0).publicKey,
      hex(vector.aliceSigning)), hex(vector.genesis));
    const context = encodeContext(founder);
    assert.deepEqual(context, hex(vector.context));
    const body = encodeBody(context, commitFixture(action));
    assert.deepEqual(body, hex(vector.commitBodies[action]));
    assert.match(decodeUtf8(body), /"1":"01","10":"0a","2":"02"/);
  });
}

test("rejects mismatched, missing and malformed Commit proposals", () => {
  const context = hex(vector.context);
  const commit = commitFixture("add");
  assert.throws(() => encodeBody(context, { ...commit, proposals: [] }), /exactly one proposal/);
  assert.throws(() => encodeBody(context, { ...commit, proposals: [...commit.proposals, ...commit.proposals] }), /exactly one proposal/);
  for (const fields of [{ groupId: "other" }, { epoch: 1 }, { senderLeafIndex: 1 }]) {
    assert.throws(() => encodeBody(context, { ...commit, ...fields }), /Proposal group, epoch, or sender differs/);
  }
  const { publicPackage } = participants();
  const mismatched = new PublicKeyPackage(
    "another-package", publicPackage.credential, publicPackage.initPublicKey, publicPackage.leafPublicKey,
    publicPackage.signingPublicKey, publicPackage.signature,
  );
  assert.throws(() => encodeBody(context, commit, mismatched), /invitee argument differs/);
  assert.throws(() => encodeBody(context, commitFixture("rotate"), participants().publicPackage), /Only an Add Commit/);
  assert.throws(() => new Proposal("g", 0, 0, "add"), /requires an invitee package/);
  assert.throws(() => new Proposal("g", 0, 0, "add", participants().publicPackage, 1), /cannot carry a target/);
  assert.throws(() => new Proposal("g", 0, 0, "remove", participants().publicPackage), /cannot carry an invitee/);
  assert.throws(() => new Proposal("g", 0, 0, "remove", null, -1), /nonnegative/);
  assert.throws(() => new Proposal("g", 0, 0, "remove", null, 1.5), /nonnegative/);
  assert.throws(() => new Proposal("g", 0, 0, "rotate", null, 0), /cannot carry a membership payload/);
  assert.throws(() => new Proposal("g", 0, 0, "unknown"), /Unknown proposal action/);
  commit.proposals[0]!.invitee = null;
  assert.throws(() => encodeBody(context, commit), /requires an invitee package/);
});

test("matches Python HKDF transition, HKDF-Expand labels, confirmation tag and signed transcript", () => {
  const context = hex(vector.context);
  const body = hex(vector.commitBodies.add);
  const initial = deriveEpochSecrets(hex(vector.seedZero));
  const seed = deriveNextSeed(initial.initSecret, hex(vector.commitSecret), body);
  assert.deepEqual(seed, hex(vector.nextSeed));
  const secrets = deriveEpochSecrets(seed);
  assert.deepEqual([
    secrets.initSecret, secrets.encryptionSecret, secrets.senderDataSecret, secrets.confirmationKey, secrets.membershipKey,
  ].map(bytesToHex), [
    vector.epochSecrets.init_secret, vector.epochSecrets.encryption_secret, vector.epochSecrets.sender_data_secret,
    vector.epochSecrets.confirmation_key, vector.epochSecrets.membership_key,
  ]);
  const tag = hmacSha256(secrets.confirmationKey, body);
  assert.deepEqual(tag, hex(vector.confirmationTag));
  assert.deepEqual(sha256(concatBytes(body, tag)), hex(vector.transcriptAfterCommit));
  assert.deepEqual(signEd25519(hex(vector.aliceSeed), concatBytes(body, tag)), hex(vector.commitSignature));
  assert.deepEqual(treeHpkeInfo(context, 0xffff_ffff, 256), hex(vector.treeInfo));
  for (const label of ["path", "node", "commit"] as const) {
    assert.deepEqual(expandTreeSecret(hex(vector.seedZero), label), hex(vector.treeSecrets[label]));
  }
  assert.throws(() => treeHpkeInfo(context, 0x1_0000_0000, 1), RangeError);
});

test("opens randomized Python HPKE ciphertext and authenticates info and tag", async () => {
  const key = hex(vector.bobInit);
  const info = hex(vector.hpkeInfo);
  const ciphertext = hex(vector.hpkeCiphertext);
  assert.equal(ciphertext.length, 32 + 32 + 16);
  assert.deepEqual(await openHpke(key, info, ciphertext), hex(vector.commitSecret));
  await assert.rejects(openHpke(key, utf8("wrong info"), ciphertext));
  const changed = ciphertext.slice();
  changed[changed.length - 1] = changed[changed.length - 1]! ^ 1;
  await assert.rejects(openHpke(key, info, changed));
  await assert.rejects(openHpke(key, info, ciphertext.slice(0, 31)), /Truncated/);
  const fresh = await sealHpke(hex(vector.bobInitPublic), info, hex(vector.commitSecret));
  assert.deepEqual(await openHpke(key, info, fresh), hex(vector.commitSecret));
  assert.deepEqual(await openHpke(Buffer.from(key), Buffer.from(info), Buffer.from(fresh)), hex(vector.commitSecret));
});

test("matches the signed Welcome body and opens Python's randomized Welcome", async () => {
  const { alice, bob, privatePackage } = participants();
  const state = groupState(1);
  assert.deepEqual(welcomeContext(vector.packageId, "info"), hex(vector.welcomeContext));
  const body = encodeWelcomeInfo(vector.packageId, state, hex(vector.seedOne));
  assert.deepEqual(body, hex(vector.welcomeBody));
  assert.deepEqual(signEd25519(alice.signingSeed, body), hex(vector.welcomeSignature));
  const welcome = {
    packageId: vector.packageId, encryptedGroupSecrets: hex(vector.welcomeSecrets), encryptedGroupInfo: hex(vector.welcomeInfo),
  };
  const service = new WelcomeService();
  const inviter = { credential: utf8(alice.userId), signingPublicKey: alice.signingPublicKey };
  const joined = await service.openWelcome(bob, privatePackage, welcome, inviter);
  assert.equal(joined.groupId, vector.groupId);
  assert.equal(joined.epoch, 1);
  assert.equal(joined.ownLeafIndex, 1);
  assert.deepEqual(joined.epochSecrets, state.epochSecrets);
  assert.deepEqual(joined.ratchetTree.root?.publicKey, state.ratchetTree.root?.publicKey);
  await assert.rejects(service.openWelcome(bob, privatePackage, { ...welcome, packageId: "wrong" }, inviter), /supplied private package/);
  await assert.rejects(service.openWelcome(bob, privatePackage, welcome, { ...inviter, signingPublicKey: bob.signingPublicKey }), /signature/);
});

test("rejects authenticated Welcome artifacts with malformed metadata", async () => {
  const { alice, bob, privatePackage, publicPackage } = participants();
  const fields = JSON.parse(decodeUtf8(hex(vector.welcomeBody))) as Record<string, unknown>;
  const inviter = { credential: utf8(alice.userId), signingPublicKey: alice.signingPublicKey };
  const infoContext = welcomeContext(vector.packageId, "info");
  for (const mutation of [{ group_id: 42 }, { title: null }, { epoch: 2 ** 53 }, { seed_hash: "群" }]) {
    const body = utf8(JSON.stringify({ ...fields, ...mutation }));
    const encryptedGroupInfo = await sealHpke(publicPackage.initPublicKey, infoContext,
      concatBytes(signEd25519(alice.signingSeed, body), body));
    await assert.rejects(new WelcomeService().openWelcome(bob, privatePackage, {
      packageId: vector.packageId, encryptedGroupSecrets: hex(vector.welcomeSecrets), encryptedGroupInfo,
    }, inviter), /Welcome/);
  }
});

test("signed JSON uses Python byte encoding detection", () => {
  const doc = '{"value":1}';
  for (const width of [2, 4] as const) {
    for (const littleEndian of [true, false]) {
      const bytes = new Uint8Array(doc.length * width);
      const view = new DataView(bytes.buffer);
      for (let index = 0; index < doc.length; index++) {
        if (width === 2) view.setUint16(index * width, doc.charCodeAt(index), littleEndian);
        else view.setUint32(index * width, doc.charCodeAt(index), littleEndian);
      }
      const parsed = parsePythonJsonBytes(bytes) as Record<string, unknown>;
      assert.equal(parsed.value, 1);
    }
  }
  assert.equal((parsePythonJsonBytes(concatBytes(hex("efbbbf"), utf8(doc))) as Record<string, unknown>).value, 1);
  const rawSurrogate = concatBytes(utf8('{"value":"'), hex("eda080"), utf8('"}'));
  const decoded = parsePythonJsonBytes(rawSurrogate) as Record<string, unknown>;
  assert.equal((decoded.value as string).charCodeAt(0), 0xd800);
});

test("matches Python ciphertext and sender metadata using a fixed reuse guard", () => {
  const { alice } = participants();
  const state = groupState(1);
  const context = applicationContext(state.groupId, state.epoch, state.transcriptHash);
  assert.deepEqual(context, hex(vector.messageContext));
  const secrets = state.epochSecrets!;
  const ratchet = initialRatchet(secrets, context, 0);
  const [envelope, next] = sealEnvelope(state, context, alice.signingSeed, utf8(vector.text),
    ratchet, secrets.senderDataSecret, () => hex(vector.guard));
  assert.deepEqual(envelope.ciphertext, hex(vector.messageCiphertext));
  assert.deepEqual(envelope.encryptedSenderData, hex(vector.messageMetadata));
  const [metadataKey, metadataNonce] = senderData(secrets.senderDataSecret, envelope.ciphertext);
  const header = decryptAes128Gcm(metadataKey, metadataNonce, envelope.encryptedSenderData, context);
  assert.deepEqual(header, hex(vector.messageHeader));
  const aad = concatBytes(context, header);
  assert.deepEqual(aad, hex(vector.messageAad));
  const step = advanceRatchet(ratchet);
  const guard = hex(vector.guard);
  const nonce = step.nonce.map((byte, index) => byte ^ guard[index]!);
  const signed = decryptAes128Gcm(step.messageKey, nonce, envelope.ciphertext, aad);
  assert.deepEqual(signed.slice(0, 64), hex(vector.messageSignature));
  assert.deepEqual(signed.slice(64), utf8(vector.text));
  assert.equal(next.nextGeneration, 1);
  assert.equal(new MessageService().decrypt(groupState(1, 1),
    applicationMessage(hex(vector.messageMetadata), hex(vector.messageCiphertext))), vector.text);
});

test("matches Python at the last unsigned 32-bit sender generation", () => {
  const current = new SenderRatchet(hex(vector.seedZero), 0xffff_ffff);
  const step = advanceRatchet(current);
  assert.deepEqual(step.messageKey, hex(vector.lastStep.key));
  assert.deepEqual(step.nonce, hex(vector.lastStep.nonce));
  assert.deepEqual(step.nextRatchet.chainSecret, hex(vector.lastStep.nextChain));
  assert.equal(step.nextRatchet.nextGeneration, 0x1_0000_0000);
  assert.throws(() => advanceRatchet(step.nextRatchet), /out of range/);
});

test("recovers the Python update-path secret and rejects invalid recipient maps and context", async () => {
  const receiver = groupState(1, 1);
  const context = encodeContext(receiver);
  const path = {
    leafPublicKey: hex(vector.treeUpdate.leafPublicKey),
    nodes: vector.treeUpdate.nodes.map((node) => ({
      nodeIndex: node.nodeIndex, publicKey: hex(node.publicKey),
      encryptedPathSecrets: new Map(node.encryptedPathSecrets.map(([index, data]) => {
        assert(typeof index === "number" && typeof data === "string");
        return [index, hex(data)] as const;
      })),
    })),
  };
  const tree = new TreeKeyService();
  const result = await tree.processUpdates(receiver, receiver.ratchetTree, 0, path, context);
  assert.deepEqual(result.commitSecret, hex(vector.treeUpdate.commitSecret));
  assert.deepEqual(x25519PublicKey(result.privateTreeKeys.get(1)!), path.nodes[0]!.publicKey);
  await assert.rejects(tree.processUpdates(receiver, receiver.ratchetTree, 0, path, utf8("wrong")));
  path.nodes[0]!.encryptedPathSecrets.clear();
  await assert.rejects(tree.processUpdates(receiver, receiver.ratchetTree, 0, path, context), /does not match the expected tree/);
});

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  ClientSecurity, decodeCommit, decodeEpochZero, decodeWelcome, EPOCH_MESSAGE_LIMIT, encodeCommit, encodeEpochZero,
  encodeWelcome, PublicKeyPackage, ServerSecurity,
} from "discord2-security-ts";
import type { ApplicationMessage, GroupPolicy, ManagedGroupState } from "discord2-security-ts";
import { bytesToHex, fromPythonHex as hex, utf8 } from "../src/internal/bytes.ts";

interface WireIdentity { userId: string; signingKey: string }
interface WirePackage {
  id: string;
  credential: string;
  init: string;
  leaf: string;
  signing: string;
  signature: string;
}
interface WireMessage { group_id: string; epoch: number; encrypted_sender_data: string; ciphertext: string }
interface GroupSummary { epoch: number; transcript: string; policy: GroupPolicy; count: number; roster: (string | null)[] }
interface CommitReply extends GroupSummary { commit: string }
interface AddReply extends CommitReply { welcome: string }
interface PackageReply { package: WirePackage; identity: WireIdentity }

function packPackage(package_: PublicKeyPackage): WirePackage {
  return {
    id: package_.packageId, credential: bytesToHex(package_.credential), init: bytesToHex(package_.initPublicKey),
    leaf: bytesToHex(package_.leafPublicKey), signing: bytesToHex(package_.signingPublicKey),
    signature: bytesToHex(package_.signature),
  };
}

function readPackage(package_: WirePackage): PublicKeyPackage {
  return new PublicKeyPackage(
    package_.id, hex(package_.credential), hex(package_.init), hex(package_.leaf), hex(package_.signing), hex(package_.signature),
  );
}

function packMessage(message: ApplicationMessage): WireMessage {
  return {
    group_id: message.groupId, epoch: message.epoch,
    encrypted_sender_data: bytesToHex(message.encryptedSenderData), ciphertext: bytesToHex(message.ciphertext),
  };
}

function readMessage(message: WireMessage): ApplicationMessage {
  return {
    groupId: message.group_id, epoch: message.epoch,
    encryptedSenderData: hex(message.encrypted_sender_data), ciphertext: hex(message.ciphertext),
  };
}

function readIdentity(identity: WireIdentity) {
  return { credential: utf8(identity.userId), signingPublicKey: hex(identity.signingKey) };
}

function verifySummary(state: ManagedGroupState, summary: GroupSummary): void {
  assert.equal(state.epoch, summary.epoch);
  assert.equal(state.policy, summary.policy);
  assert.equal(state.epochMessageCount, summary.count);
  assert.equal(bytesToHex(state.transcriptHash), summary.transcript);
  assert.deepEqual(state.memberSigningKeys.map((key) => key === null ? null : bytesToHex(key)), summary.roster);
}

test("Python and TypeScript public APIs interoperate across Add, rotation and removal", { timeout: 45_000 }, async () => {
  const child = spawn(process.env.SECURITY_INTEROP_PYTHON ?? "python", ["-u", "-m", "SecurityTS.tests.api_interop"], {
    cwd: fileURLToPath(new URL("../../", import.meta.url)), stdio: ["pipe", "pipe", "inherit"],
  });
  await once(child, "spawn");
  const closed = once(child, "close") as Promise<[number | null, NodeJS.Signals | null]>;
  const lines = createInterface({ input: child.stdout });
  const replies = lines[Symbol.asyncIterator]();

  async function request<T>(operation: string, values: Record<string, unknown>): Promise<T> {
    child.stdin.write(JSON.stringify({ operation, ...values }) + "\n");
    const reply = await replies.next();
    assert(!reply.done, "Python did not reply to " + operation);
    return JSON.parse(reply.value) as T;
  }

  try {
    const bob = new ClientSecurity("bob", "Bob", globalThis.crypto.getRandomValues(new Uint8Array(32)));
    const bobIdentity = { userId: "bob", signingKey: bytesToHex(bob.signingPublicKey) };
    const [bobPackage] = bob.generateKeyPackages();
    assert(bobPackage);
    const started = await request<AddReply & { identity: WireIdentity; snapshot: string }>("start", {
      package: packPackage(bobPackage.publicPackage), identity: bobIdentity,
    });
    const pythonSnapshot = decodeEpochZero(hex(started.snapshot), readIdentity(started.identity).signingPublicKey);
    assert.equal(bytesToHex(encodeEpochZero(pythonSnapshot)), started.snapshot);
    assert.equal(bytesToHex(ServerSecurity.genesisTranscriptHash(
      pythonSnapshot.groupId, pythonSnapshot.title, pythonSnapshot.ratchetTree.getLeaf(0).publicKey,
      readIdentity(started.identity).signingPublicKey, pythonSnapshot.policy,
    )), bytesToHex(pythonSnapshot.transcriptHash));
    const localGenesis = bob.createGroup("ts-interop-snapshot", "Epoch zero 𝄞");
    verifySummary(localGenesis, await request<GroupSummary>("snapshot", {
      userId: "bob", snapshot: bytesToHex(encodeEpochZero(localGenesis)), identity: bobIdentity,
    }));
    assert.equal(bytesToHex(encodeWelcome(decodeWelcome(hex(started.welcome)))), started.welcome);
    let state = await bob.joinGroup(decodeWelcome(hex(started.welcome)), bobPackage.privatePackage, readIdentity(started.identity));
    verifySummary(state, started);
    assert.equal(state.epoch, 1);
    assert.equal(state.policy, "equal-member");
    assert.equal(decodeCommit(hex(started.commit)).proposals[0]?.action, "add");

    async function fromTypeScript(plaintext: string, recipients: readonly string[]): Promise<WireMessage> {
      const before = state.epochMessageCount;
      const sent = bob.encryptMessage(state, plaintext);
      assert.equal(state.epochMessageCount, before);
      state = sent.state;
      const message = packMessage(sent.envelope);
      for (const recipient of recipients) {
        verifySummary(state, await request<GroupSummary>("receive", {
          userId: recipient, message, plaintext, senderLeafIndex: state.ownLeafIndex,
        }));
      }
      return message;
    }

    async function fromPython(sender: string, senderLeafIndex: number, plaintext: string, recipients: readonly string[]) {
      const { message } = await request<{ message: WireMessage }>("send", { userId: sender, plaintext });
      const before = state.epochMessageCount;
      const received = bob.decryptMessage(state, readMessage(message));
      assert.deepEqual([received.senderLeafIndex, received.plaintext], [senderLeafIndex, plaintext]);
      assert.equal(state.epochMessageCount, before);
      state = received.state;
      for (const recipient of recipients) {
        verifySummary(state, await request<GroupSummary>("receive", { userId: recipient, message, plaintext, senderLeafIndex }));
      }
    }

    async function applyOnBoth(result: CommitReply, pythonContinuers: readonly string[]) {
      const commit = decodeCommit(hex(result.commit));
      assert.equal(bytesToHex(encodeCommit(commit)), result.commit);
      assert.equal(bytesToHex(ServerSecurity.verifyCommit(
        commit, state.policy, state.transcriptHash, state.requireActiveSigningKey(commit.senderLeafIndex),
      )!), result.transcript);
      const staged = await bob.processCommit(state, commit);
      assert.equal(state.epoch, commit.epoch);
      state = bob.mergeCommit(state, staged);
      verifySummary(state, result);
      for (const peer of pythonContinuers) {
        verifySummary(state, await request<GroupSummary>("apply", { userId: peer, commit: result.commit }));
      }
    }

    await fromTypeScript("TypeScript to Python after Add", ["alice"]);
    await fromPython("alice", 0, "Python to TypeScript after Add", []);

    const carol = await request<PackageReply>("package", { userId: "carol" });
    const carolPackage = readPackage(carol.package);
    const carolIdentity = readIdentity(carol.identity);
    assert(ServerSecurity.verifyKeyPackage(carolPackage, "carol", carolIdentity.signingPublicKey));
    const added = await bob.addMember(state, carolPackage, carolIdentity);
    state = added.state;
    assert.equal(state.epoch, 2);
    verifySummary(state, await request<GroupSummary>("apply", { userId: "alice", commit: bytesToHex(encodeCommit(added.commit)) }));
    verifySummary(state, await request<GroupSummary>("join", {
      userId: "carol", welcome: bytesToHex(encodeWelcome(added.welcome)), inviter: bobIdentity,
    }));
    await fromTypeScript("Bob's group after TypeScript Commit and Welcome", ["alice", "carol"]);
    await fromPython("carol", 2, "Carol joined using a TypeScript Welcome", ["alice"]);

    const dana = await request<PackageReply>("package", { userId: "dana" });
    const pythonAdd = await request<AddReply>("add", { userId: "carol", package: dana.package, identity: dana.identity });
    assert.equal(decodeCommit(hex(pythonAdd.commit)).senderLeafIndex, 2);
    await applyOnBoth(pythonAdd, ["alice"]);
    verifySummary(state, await request<GroupSummary>("join", {
      userId: "dana", welcome: pythonAdd.welcome, inviter: carol.identity,
    }));
    assert.equal(state.epoch, 3);

    for (let index = 0; index < EPOCH_MESSAGE_LIMIT; index++) {
      if (index % 2 === 0) {
        await fromTypeScript("closed-epoch TypeScript " + index, ["alice", "carol", "dana"]);
      } else {
        await fromPython("dana", 3, "closed-epoch Python " + index, ["alice", "carol"]);
      }
      assert.equal(state.epochMessageCount, index + 1);
    }
    assert.equal(state.rotationDue, true);

    const rotation = await request<CommitReply>("rotate", { userId: "dana" });
    assert.equal(decodeCommit(hex(rotation.commit)).proposals[0]?.action, "rotate");
    assert.equal(decodeCommit(hex(rotation.commit)).senderLeafIndex, 3);
    await applyOnBoth(rotation, ["alice", "carol"]);
    assert.equal(state.epoch, 4);
    assert.equal(state.epochMessageCount, 0);
    await fromTypeScript("TypeScript after rotation", ["alice", "carol", "dana"]);
    await fromPython("alice", 0, "Python after rotation", ["carol", "dana"]);

    const removal = await request<CommitReply>("remove", { userId: "carol", leafIndex: 0 });
    assert.equal(decodeCommit(hex(removal.commit)).proposals[0]?.action, "remove");
    assert.equal(decodeCommit(hex(removal.commit)).senderLeafIndex, 2);
    await applyOnBoth(removal, ["dana"]);
    assert.equal(state.epoch, 5);
    assert.equal(state.epochMessageCount, 0);
    assert.equal(state.memberSigningKeys[0], null);
    assert.equal(state.ratchetTree.getLeaf(0).publicKey.length, 0);
    assert.equal(state.ownLeafIndex, 1);
    await request("reject-removal", { userId: "alice", commit: removal.commit });
    const postRemoval = await fromTypeScript("TypeScript after removal", ["carol", "dana"]);
    await request("reject-message", { userId: "alice", message: postRemoval, transcript: removal.transcript });
    await fromPython("dana", 3, "Python after removal", ["carol"]);

    child.stdin.end();
    assert.deepEqual(await closed, [0, null]);
  } finally {
    lines.close();
    if (child.exitCode === null && child.signalCode === null) child.kill();
  }
});

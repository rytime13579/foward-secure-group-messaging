import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ClientSecurity, decodeCommit, decodeWelcome, encodeCommit, encodeWelcome, ServerSecurity,
} from "discord2-security-ts";
import { decodeUtf8, utf8 } from "../src/internal/bytes.ts";

test("membership wire round-trips, accepts legacy field ordering and rejects malformed artifacts", async () => {
  const alice = new ClientSecurity("alice", "Alice", crypto.getRandomValues(new Uint8Array(32)));
  const bob = new ClientSecurity("bob", "Bob", crypto.getRandomValues(new Uint8Array(32)));
  const group = alice.createGroup("group-群", "Group");
  const [package_] = bob.generateKeyPackages();
  const added = await alice.addMember(group, package_!.publicPackage, {
    credential: utf8("bob"), signingPublicKey: bob.signingPublicKey,
  });
  const bytes = encodeCommit(added.commit);
  const welcome = encodeWelcome(added.welcome);
  assert.deepEqual(encodeCommit(decodeCommit(bytes)), bytes);
  assert.deepEqual(encodeWelcome(decodeWelcome(welcome)), welcome);
  const { version, ...fields } = JSON.parse(decodeUtf8(bytes)) as Record<string, unknown>;
  assert.deepEqual(encodeCommit(decodeCommit(utf8(JSON.stringify({ version, ...fields })))), bytes);
  for (const mutation of [
    { epoch: 2 ** 53 }, { sender: true }, { target: 1 }, { group_id: "" }, { signature: "aa" },
    { leaf: "AA".repeat(32) }, { action: "unknown" },
    { nodes: [{ index: 1, key: "aa".repeat(32), encrypted: [[2, "aa"], [2, "bb"]] }] },
  ]) {
    assert.throws(() => decodeCommit(utf8(JSON.stringify({ version, ...fields, ...mutation }))));
  }
  assert.throws(() => decodeCommit(utf8(decodeUtf8(bytes).replace('"epoch":0', '"epoch":0.0'))));
  assert.throws(() => decodeCommit(utf8(decodeUtf8(bytes).slice(0, -1) + ',"version":1}')));
  assert.throws(() => decodeWelcome(utf8('{"version":1,"package_id":"test","secrets":"00","secrets":"01","info":"00"}')));
  assert.throws(() => decodeWelcome(utf8('{"version":1,"package_id":"test","secrets":"00","info":"00\\n"}')));

  const key = alice.signingPublicKey;
  assert.deepEqual(ServerSecurity.genesisTranscriptHash(group.groupId, group.title, group.ratchetTree.getLeaf(0).publicKey,
    key, group.policy), group.transcriptHash);
  assert.deepEqual(ServerSecurity.verifyCommit(added.commit, group.policy, group.transcriptHash, key), added.state.transcriptHash);
  assert.equal(ServerSecurity.verifyCommit({ ...added.commit, signature: new Uint8Array(64) }, group.policy, group.transcriptHash, key), null);
  assert.equal(ServerSecurity.verifyCommit(added.commit, group.policy, new Uint8Array(32), key), null);
  assert.equal(ServerSecurity.verifyCommit(added.commit, group.policy, new Uint8Array(), key), null);
});

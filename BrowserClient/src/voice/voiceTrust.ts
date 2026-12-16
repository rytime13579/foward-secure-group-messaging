import type { GroupRoster } from "../chat/groupChat";
import { base64 } from "../chat/membershipCodec";
import { matches, record, TrustFailure, uuid } from "./voiceTypes";
import type { VoiceAccount, VoiceGroup, VoiceIdentity, VoicePeer } from "./voiceTypes";

export type VoiceRoster = ReadonlyMap<string, VoiceIdentity>;

// Only the intersection of locally verified leaves and currently authorized
// browser devices can exchange audio. A roster ahead of local sync can revoke
// immediately, but cannot grant access to a new leaf.
export function verifyRoster(group: VoiceGroup, self: VoiceAccount, roster: GroupRoster,
  previous?: VoiceRoster): VoiceRoster {
  if (!record(roster) || !Number.isSafeInteger(roster.epoch) || roster.epoch < group.epoch
      || !Array.isArray(roster.members) || (roster.accounts !== undefined && !Array.isArray(roster.accounts))) {
    throw new TrustFailure();
  }
  const trusted = new Map<string, VoiceIdentity>();
  const accounts = new Map<string, string>();
  for (const account of roster.accounts ?? []) {
    if (!record(account) || !uuid(account.account_id) || typeof account.username !== "string" || !account.username
        || accounts.has(account.account_id)) throw new TrustFailure();
    accounts.set(account.account_id, account.username);
  }
  const seen = new Set<string>();
  for (const member of roster.members) {
    if (!record(member) || typeof member.device_id !== "string" || !member.device_id) throw new TrustFailure();
    const { device_id, account_id, username, signing_public_key_b64 } = member;
    if (seen.has(device_id)) throw new TrustFailure();
    seen.add(device_id);
    const key = group.signingKeys.get(device_id);
    if (!key || !signing_public_key_b64) continue;
    const old = previous?.get(device_id);
    if (!uuid(account_id) || typeof username !== "string" || !username || signing_public_key_b64 !== base64(key)
        || (group.policy === "equal-member" && accounts.get(account_id) !== username)
        || (old && (old.account_id !== account_id || base64(old.signingPublicKey) !== signing_public_key_b64))) {
      throw new TrustFailure();
    }
    trusted.set(device_id, { device_id, account_id, username,
      credential: new TextEncoder().encode(device_id), signingPublicKey: key });
  }
  if (!matches(self, trusted.get(self.device_id))) throw new TrustFailure();
  return trusted;
}

export function verifiedParticipants(peers: VoicePeer[], trusted: VoiceRoster): VoicePeer[] {
  const devices = new Set<string>();
  const generations = new Set<string>();
  return peers.filter((peer) => {
    if (devices.has(peer.device_id) || generations.has(peer.generation)) throw new TrustFailure();
    devices.add(peer.device_id);
    generations.add(peer.generation);
    const identity = trusted.get(peer.device_id);
    if (!identity) return false;
    if (!matches(peer, identity)) throw new TrustFailure();
    return true;
  });
}

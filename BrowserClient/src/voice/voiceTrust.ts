import type { GroupRoster } from "../chat/groupChat";
import { base64 } from "../chat/membershipCodec";
import { matches, TrustFailure, uuid } from "./voiceTypes";
import type { VoiceAccount, VoiceGroup, VoiceIdentity, VoicePeer } from "./voiceTypes";

export type VoiceRoster = ReadonlyMap<string, VoiceIdentity>;

// Only the intersection of locally verified leaves and currently authorized
// browser devices can exchange audio. A roster ahead of local sync can revoke
// immediately, but cannot grant access to a new leaf.
export function verifyRoster(group: VoiceGroup, self: VoiceAccount, roster: GroupRoster,
  previous?: VoiceRoster): VoiceRoster {
  const trusted = new Map<string, VoiceIdentity>();
  const accounts = new Map(roster.accounts?.map((entry) => [entry.account_id, entry.username]));
  const seen = new Set<string>();
  if (!Number.isSafeInteger(roster.epoch) || roster.epoch < group.epoch) throw new TrustFailure();
  for (const member of roster.members) {
    const { device_id, account_id, username, signing_public_key_b64 } = member;
    if (seen.has(device_id)) throw new TrustFailure();
    seen.add(device_id);
    const key = group.signingKeys.get(device_id);
    if (!key || !signing_public_key_b64) continue;
    const old = previous?.get(device_id);
    if (!uuid(account_id) || !username || signing_public_key_b64 !== base64(key)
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

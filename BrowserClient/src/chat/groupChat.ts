import { EPOCH_MESSAGE_LIMIT, PrivateKeyPackage } from "discord2-security-ts";
import type { AttachmentDescriptor, ClientSecurity, GroupPolicy, ManagedGroupState, SignedCommit, VoiceSignal, Welcome } from "discord2-security-ts";
import { AttachmentClient, parseStagedAttachments } from "./attachmentClient";
import type { AttachmentTransferOptions, StagedAttachment } from "./attachmentClient";
import { decodeMessageContent, encodeMessageContent, messageContentPrefix, validateMessageAttachments } from "./messageContent";
import type { MessageContent } from "./messageContent";
import { BrowserAuthError, listDevices, loadDeviceSecurity, request } from "./browserAuth";
import { open, PersonalHistory, seal } from "./personalHistory";
import type { HistoryUpload, PersonalMessage } from "./personalHistory";
import { restore, snapshot, withChatStore } from "./chatStore";
import { base64, decodeCommit, decodePackage, decodeWelcome, encodeCommit, encodePackage, encodeWelcome, unbase64 } from "./membershipCodec";

type Roster = (string | null)[];
type DeliveryKind = "welcome" | "removed" | "rotation" | "commit";
interface Delivery {
  delivery_id: string;
  recipient_user_id: string;
  kind: DeliveryKind;
  payload: string;
}
interface InboxItem extends Delivery {
  group_id: string;
  founder_user_id: string;
  committer_user_id?: string;
  epoch: number;
  leaf_user_ids: Roster;
  invitation_id: string | null;
  device_join_request_id?: string;
  committer_signing_public_key_b64?: string;
  package_id: string | null;
}
interface Packet {
  epoch: number;
  encrypted_sender_data: string;
  ciphertext: string;
  attachment_ids?: readonly string[];
}
interface Receipt {
  group_id: string;
  message_id: string;
  transcript_index: number;
}
type ArchivePacket = Packet & Receipt;
interface Batch {
  active_epoch: number;
  accepted: number;
  limit: number;
  messages: ArchivePacket[];
  revoked_device_ids: string[];
}
interface History extends MessageContent {
  id: string;
  sender: string;
  epoch: number;
  index: number | null;
  failed?: true;
  protectedAttachments?: string;
  accountSync?: "pending" | "synced" | HistoryUpload;
}
interface Publication {
  next: ReturnType<typeof snapshot>;
  body: {
    member_user_ids: string[];
    invitation_id: string | null;
    device_join_request_id?: string;
    removed_account_id?: string;
    previous_message_count: number;
    rotation_token?: string;
    membership: { leaf_user_ids: Roster; deliveries: Delivery[] };
  };
}
interface Group {
  id: string;
  name: string;
  roster: Roster;
  state: ReturnType<typeof snapshot> | null;
  registered: boolean;
  joinedEpoch?: number;
  history: History[];
  outbox: { id: string; packet: Packet; next?: ReturnType<typeof snapshot> } | null;
  publication: Publication | null;
}
export interface Invitation {
  invitation_id: string;
  group_id: string;
  group_name: string;
  inviter_user_id: string;
  inviter_account_id?: string;
  inviter_username?: string;
  invitee_user_id?: string | null;
  invitee_account_id?: string | null;
  invitee_username?: string;
  inviter_signing_public_key_b64?: string;
  policy?: GroupPolicy;
  status: "pending" | "accepted" | "claimed" | "completed" | "expired" | "declined";
  joined_epoch?: number;
  committer_user_id?: string;
  committer_signing_public_key_b64?: string;
}
export interface AttachmentSendOptions extends AttachmentTransferOptions {
  onDraft?: (id: string) => void;
  onPublishing?: () => void;
}

interface AttachmentDraft {
  id: string;
  groupId: string;
  text: string;
  staged?: StagedAttachment[];
  protectedStage?: string;
}

interface ChatData {
  groups: Group[];
  attachmentDrafts?: AttachmentDraft[];
  applied: string[];
  pendingAcks?: Set<string>;
  joinedGroupId?: string;
  offers: Map<string, {
    public: ReturnType<typeof encodePackage>;
    init: Uint8Array;
    leaf: Uint8Array;
    inviter?: { groupId: string; deviceId: string; signingPublicKey: string };
    deviceJoin?: { groupId: string; requestId?: string };
  }>;
}
interface AccountGroup {
  group_id: string;
  group_name: string;
  participation: "device_required" | "approval_required" | "join_required" | "join_pending" | "enrolled";
}
interface DeviceJoinRequest {
  request_id: string;
  group_id: string;
  device_id: string;
  package_id: string;
  joined_epoch: number | null;
}
export interface GroupRoster {
  epoch: number;
  members: { device_id: string; username: string | null; online: boolean; account_id?: string | null;
    signing_public_key_b64?: string }[];
  accounts?: { account_id: string; username: string; online: boolean }[];
}

export interface ChatView {
  groups: { id: string; name: string; epoch: number | null; members: string[]; canManage: boolean; joinedEpoch?: number;
    policy: GroupPolicy | undefined; history: History[]; waiting?: "approval" | "joining";
    signingKeys?: ReadonlyMap<string, Uint8Array> }[];
  invitations: Invitation[];
  chatError?: string;
  retryAt?: number;
  joinedGroupId?: string;
}

export interface HistoryView {
  version: number;
  messages: readonly PersonalMessage[];
  error: string;
}

export class GroupEpochPending extends Error {
  constructor(readonly groupId: string, readonly epoch: number) {
    super("Waiting for the group epoch to advance.");
  }
}

const groups = "/api/groups/";
const invites = "/api/invitations";
const inbox = "/api/membership-inbox";
const rotationRequestTimeout = 5_000;
const rotationRetryDelay = 500;
const groupPath = (id: string) => groups + encodeURIComponent(id);
const deviceJoinsPath = (id: string) => groupPath(id) + "/device-joins";
const deviceJoinOfferId = (id: string) => "device-join:" + id;
const nonempty = (roster: Roster): string[] => roster.filter((id): id is string => id !== null);
const initial = (): ChatData => ({ groups: [], applied: [], offers: new Map() });
type Save = () => Promise<void>;

function newGroup(id: string, name: string, state: ManagedGroupState, roster: Roster, registered: boolean): Group {
  return { id, name, roster, state: snapshot(state), registered, history: [], outbox: null, publication: null };
}

function validateRoster(state: ManagedGroupState, roster: Roster, deviceId: string): void {
  if (roster[state.ownLeafIndex] !== deviceId || roster.length !== state.memberSigningKeys.length
      || new Set(nonempty(roster)).size !== nonempty(roster).length
      || roster.some((id, index) => (id === null) !== (state.memberSigningKeys[index] === null))) {
    throw new Error("Membership delivery does not match the applied group state.");
  }
}

function membershipConflict(error: unknown): boolean {
  return error instanceof BrowserAuthError && error.archiveRejection === "epoch-changed";
}

function equalEpochConflict(error: unknown): boolean {
  return error instanceof BrowserAuthError
    && ["epoch-changed", "rotation-turn", "removal-required"].includes(error.archiveRejection ?? "");
}

function transientRequestFailure(error: unknown): boolean {
  if (error instanceof BrowserAuthError) return error.status >= 500;
  return error instanceof TypeError || (error instanceof DOMException && error.name === "TimeoutError");
}

function deviceJoinChanged(error: unknown): boolean {
  return error instanceof BrowserAuthError && [403, 404, 409].includes(error.status);
}

function validateTransitionRoster(current: Roster, next: Roster, commit: SignedCommit): void {
  const proposal = commit.proposals[0];
  const expected = [...current];
  if (proposal?.action === "add" && proposal.invitee) {
    expected.push(new TextDecoder("utf-8", { fatal: true }).decode(proposal.invitee.credential));
  } else if (proposal?.action === "remove" && proposal.targetLeafIndex !== null) {
    const target = proposal.targetLeafIndex;
    for (const leaf of typeof target === "number" ? [target] : target) expected[leaf] = null;
  }
  if (next.length !== expected.length || expected.some((device, index) => device !== next[index])) {
    throw new Error("Membership roster does not match the signed Commit.");
  }
}

export class GroupChat {
  private personalHistory?: PersonalHistory;
  private activeHistorySync: Promise<HistoryView | undefined> | undefined;
  private syncHistoryAgain = false;
  private invitations: Invitation[] = [];
  private accountGroups: AccountGroup[] | undefined;
  private activeSync: Promise<ChatView> | undefined;
  private syncAgain = false;
  private enrollmentRetryAt: number | undefined;
  private rotationRetries = new Map<string, number>();
  private readonly attachments: AttachmentClient;

  private constructor(
    private readonly deviceId: string, private readonly account: string, private readonly security: ClientSecurity,
  ) {
    this.attachments = new AttachmentClient(deviceId);
  }

  static async open(account: string, deviceId: string | null): Promise<GroupChat> {
    if (!deviceId) throw new Error("Enroll this browser before opening chat.");
    return new GroupChat(deviceId, account, await loadDeviceSecurity(account, deviceId));
  }

  signVoiceSignal(signal: VoiceSignal) {
    return this.security.signVoiceSignal(signal);
  }

  // Export only the public leaves of the locally applied Welcome/Commit chain.
  // A pending publication, directory lookup or server call roster cannot add a key.
  private signingKeys(group: Group) {
    const state = group.state;
    if (!group.registered || !state || state.groupId !== group.id
        || group.roster[state.ownLeafIndex] !== this.deviceId
        || group.roster.length !== state.memberSigningKeys.length) return;
    const keys = new Map<string, Uint8Array>();
    for (const [index, device] of group.roster.entries()) {
      const key = state.memberSigningKeys[index];
      if (device === null && key === null) continue;
      if (!device || key?.length !== 32 || keys.has(device)) return;
      keys.set(device, key.slice());
    }
    const own = keys.get(this.deviceId);
    if (own && base64(own) === base64(this.security.signingPublicKey)) return keys;
  }

  async unlockHistory(passphrase: string): Promise<void> {
    await this.withHistoryLock(async () => {
      this.personalHistory = await PersonalHistory.unlock(this.account, passphrase);
    });
  }

  async recoverHistory(secret: string): Promise<void> {
    await this.withHistoryLock(async () => {
      this.personalHistory = await PersonalHistory.recover(this.account, secret);
    });
  }

  useRecoveredHistory(history: PersonalHistory): void {
    this.personalHistory ??= history;
  }

  historyRecoverySecret(): Promise<string> {
    if (!this.personalHistory) throw new Error("Unlock personal history first.");
    return this.personalHistory.recoverySecret();
  }

  async rotateHistory(): Promise<void> {
    await this.withHistoryLock(async () => {
      if (!this.personalHistory) throw new Error("Unlock personal history first.");
      try {
        await this.personalHistory.rotate();
      } catch (error) {
        if (error instanceof BrowserAuthError && error.status === 409) await this.personalHistory.refresh();
        throw error;
      }
    });
  }

  private async withHistoryLock<T>(use: () => Promise<T>): Promise<T> {
    return await navigator.locks.request("group-chat-history:" + this.deviceId, use);
  }

  syncHistory(): Promise<HistoryView | undefined> {
    if (!this.personalHistory) return Promise.resolve(undefined);
    if (this.activeHistorySync) {
      this.syncHistoryAgain = true;
    } else {
      this.activeHistorySync = this.withHistoryLock(async () => {
        let view: HistoryView | undefined;
        do {
          this.syncHistoryAgain = false;
          const history = this.personalHistory!;
          let error = "";
          try {
            await this.syncPersonalHistory(history);
          } catch (problem) {
            error = problem instanceof Error ? problem.message : "Could not sync personal history.";
          }
          view = { version: history.version, messages: history.messages, error };
        } while (this.syncHistoryAgain);
        return view;
      }).finally(() => { this.activeHistorySync = undefined; });
    }
    return this.activeHistorySync;
  }

  private run<T>(use: (data: ChatData, save: Save) => Promise<T>): Promise<T> {
    return withChatStore(this.deviceId, initial, async (data, persist, attachmentKey) => {
      const context = (kind: string, groupId: string, id: string) =>
        JSON.stringify(["d2 local attachment state v1", this.deviceId, kind, groupId, id]);
      for (const group of data.groups) {
        for (const entry of group.history) {
          if (!entry.protectedAttachments) continue;
          try {
            entry.attachments = validateMessageAttachments(
              await open(await attachmentKey(), context("message", group.id, entry.id), entry.protectedAttachments),
              group.id,
            );
          } catch {
            // Local storage failure must not block ratchet synchronization or expose descriptor data.
            delete entry.attachments;
          }
        }
      }
      for (const draft of data.attachmentDrafts ?? []) {
        if (!draft.protectedStage) continue;
        try {
          draft.staged = parseStagedAttachments(
            await open(await attachmentKey(), context("draft", draft.groupId, draft.id), draft.protectedStage), draft.groupId,
          );
        } catch {
          delete draft.staged;
        }
      }

      return use(data, async () => {
        const groups = [];
        for (const group of data.groups) {
          const history = [];
          for (const entry of group.history) {
            if (entry.attachments?.length && !entry.protectedAttachments) {
              entry.protectedAttachments = await seal(
                await attachmentKey(), context("message", group.id, entry.id), entry.attachments,
              );
            }
            const { attachments: _inMemoryAttachments, ...persisted } = entry;
            history.push(persisted);
          }
          groups.push({ ...group, history });
        }
        const attachmentDrafts = [];
        for (const draft of data.attachmentDrafts ?? []) {
          if (draft.staged && !draft.protectedStage) {
            draft.protectedStage = await seal(await attachmentKey(), context("draft", draft.groupId, draft.id), draft.staged);
          }
          const { staged: _inMemoryStage, ...persisted } = draft;
          attachmentDrafts.push(persisted);
        }
        await persist({ ...data, groups, ...(data.attachmentDrafts ? { attachmentDrafts } : {}) });
      });
    });
  }

  async create(name: string, id: string = crypto.randomUUID()): Promise<string> {
    return this.run(async (data, save) => {
      let group = data.groups.find((entry) => entry.id === id);
      if (group) {
        if (group.name !== name) throw new Error("The saved group has a different name.");
      } else {
        const devices = await listDevices();
        if (!devices.some((device) => device.device_id === this.deviceId && device.group_approved && !device.revoked)) {
          throw new Error("This browser needs group approval before it can create a group.");
        }
        const state = this.security.createGroup(id, name);
        group = newGroup(id, name, state, [this.deviceId], false);
        data.groups.push(group);
        await save();
      }
      await this.register(group, save);
      return group.id;
    });
  }

  inviteDevice(groupId: string, deviceId: string): Promise<void> {
    return request(groupPath(groupId) + "/invitations", "POST", { invitee_user_id: deviceId });
  }

  inviteFriend(groupId: string, accountId: string): Promise<void> {
    return request(groupPath(groupId) + "/invitations/friends/" + encodeURIComponent(accountId), "POST");
  }

  decline(invitation: Invitation): Promise<void> {
    return request(invites + "/" + invitation.invitation_id + "/decision", "PUT", { decision: "decline" });
  }

  async accept(invitation: Invitation): Promise<void> {
    await this.run(async (data, save) => {
      const invitationId = invitation.invitation_id;
      let offer = data.offers.get(invitationId);
      if (!offer) {
        const [key] = this.security.generateKeyPackages();
        if (!key) throw new Error("Could not generate an invitation key package.");
        offer = { public: encodePackage(key.publicPackage), init: key.privatePackage.initPrivateKey, leaf: key.privatePackage.leafPrivateKey };
        if (invitation.policy === "equal-member") {
          if (!invitation.inviter_signing_public_key_b64) throw new Error("Missing invitation signing identity.");
          offer.inviter = { groupId: invitation.group_id, deviceId: invitation.inviter_user_id,
            signingPublicKey: invitation.inviter_signing_public_key_b64 };
        }
        data.offers.set(invitationId, offer);
        await save();
      }
      await request(invites + "/" + invitationId + "/decision", "PUT", { decision: "accept", key_package: offer.public });
    });
  }

  async enroll(invitation: Invitation): Promise<void> {
    await this.run(async (data, save) => { await this.enrollInvitation(data, save, invitation); });
  }

  private async enrollInvitation(data: ChatData, save: Save, invitation: Invitation): Promise<boolean> {
    const { group, state } = await this.prepareTransition(data, invitation.group_id, save);
    if (invitation.invitee_user_id && group.roster.includes(invitation.invitee_user_id)) return false;
    const claim = await request<{
      key_package: ReturnType<typeof encodePackage>; invitee_user_id?: string; completed?: boolean;
    }>(invites + "/" + invitation.invitation_id + "/claim", "POST", undefined, AbortSignal.timeout(rotationRequestTimeout));
    if (claim.completed) return false;
    const device = claim.invitee_user_id ?? invitation.invitee_user_id;
    if (!device || (invitation.invitee_user_id && device !== invitation.invitee_user_id)) {
      throw new Error("The claimed package does not match the accepting device.");
    }
    const result = await this.security.addMember(state, decodePackage(claim.key_package), await this.identity(device));
    await this.stage(group, result.state, result.commit, [...group.roster, device], save,
      { id: invitation.invitation_id, recipient: device, welcome: result.welcome });
    return true;
  }

  private async completeAccountInvitations(data: ChatData, save: Save): Promise<void> {
    for (const invitation of this.invitations) {
      if (invitation.policy !== "equal-member" || !invitation.invitee_account_id || !invitation.invitee_user_id
          || (invitation.status !== "accepted" && invitation.status !== "claimed")) continue;
      const group = data.groups.find(({ id }) => id === invitation.group_id);
      if (!group || !this.canManage(group) || group.roster.includes(invitation.invitee_user_id)) continue;
      try {
        if (await this.enrollInvitation(data, save, invitation)) this.syncAgain = true;
        else this.enrollmentRetryAt = performance.now() + 1_000;
      } catch (error) {
        if (error instanceof GroupEpochPending || equalEpochConflict(error) || transientRequestFailure(error)) {
          this.enrollmentRetryAt = performance.now() + 1_000;
          return;
        }
        // The invitation or this device's eligibility can change while claiming.
        if (!(error instanceof BrowserAuthError && [403, 404, 409].includes(error.status))) throw error;
      }
    }
  }

  private async requestDeviceJoins(data: ChatData, save: Save, accountGroups: AccountGroup[]): Promise<void> {
    for (const [id, offer] of data.offers) {
      const join = offer.deviceJoin;
      if (join && (!accountGroups.some((group) => group.group_id === join.groupId)
          || data.groups.some((group) => group.id === join.groupId && group.state))) {
        data.offers.delete(id);
        await save();
      }
    }
    for (const group of accountGroups) {
      const id = deviceJoinOfferId(group.group_id);
      let offer = data.offers.get(id);
      if (group.participation === "approval_required" || group.participation === "device_required") continue;
      if (group.participation === "join_required") {
        // A device with local group state has already joined or been explicitly removed.
        if (data.groups.some((local) => local.id === group.group_id)) continue;
        if (!offer?.deviceJoin || offer.deviceJoin.requestId) {
          const [key] = this.security.generateKeyPackages();
          if (!key) throw new Error("Could not generate a device join key package.");
          offer = {
            public: encodePackage(key.publicPackage), init: key.privatePackage.initPrivateKey,
            leaf: key.privatePackage.leafPrivateKey, deviceJoin: { groupId: group.group_id },
          };
          data.offers.set(id, offer);
          await save();
        }
      }
      if (!offer?.deviceJoin || offer.deviceJoin.requestId) continue;
      try {
        const joined = await request<DeviceJoinRequest>(
          deviceJoinsPath(group.group_id), "POST", offer.public, AbortSignal.timeout(rotationRequestTimeout),
        );
        if (joined.group_id !== group.group_id || joined.device_id !== this.deviceId
            || joined.package_id !== offer.public.package_id || !joined.request_id) {
          throw new Error("The server's device join does not match this browser's saved key package.");
        }
        offer.deviceJoin.requestId = joined.request_id;
        await save();
      } catch (error) {
        if (!deviceJoinChanged(error) && !transientRequestFailure(error)) throw error;
        if (error instanceof BrowserAuthError && error.status === 409 && group.participation === "join_required") {
          // A cancelled request's package cannot be reused.
          data.offers.delete(id);
          await save();
        }
        this.enrollmentRetryAt = performance.now() + 1_000;
      }
    }
  }

  private async completeDeviceJoins(data: ChatData, save: Save): Promise<void> {
    for (const group of data.groups) {
      if (group.state?.policy !== "equal-member" || !this.canManage(group)
          || !this.accountGroups?.some((row) => row.group_id === group.id && row.participation === "enrolled")) continue;
      try {
        const pending = await request<(DeviceJoinRequest & { key_package: ReturnType<typeof encodePackage> })[]>(
          deviceJoinsPath(group.id), "GET", undefined, AbortSignal.timeout(rotationRequestTimeout),
        );
        const join = pending.find((candidate) => !group.roster.includes(candidate.device_id));
        if (!join) continue;
        const { state } = await this.prepareTransition(data, group.id, save);
        if (group.roster.includes(join.device_id)) continue;
        if (join.group_id !== group.id || join.key_package.package_id !== join.package_id) {
          throw new Error("Device join work does not match the group or key package.");
        }
        const key = decodePackage(join.key_package);
        const result = await this.security.addMember(state, key, {
          credential: new TextEncoder().encode(join.device_id), signingPublicKey: key.signingPublicKey,
        });
        const published = await this.stage(group, result.state, result.commit, [...group.roster, join.device_id], save,
          { id: join.request_id, recipient: join.device_id, welcome: result.welcome, deviceJoin: true });
        if (published) this.syncAgain = true;
      } catch (error) {
        if (error instanceof GroupEpochPending || deviceJoinChanged(error) || transientRequestFailure(error)) {
          this.enrollmentRetryAt = performance.now() + 1_000;
          continue;
        }
        throw error;
      }
    }
  }

  async acknowledgeOpenedGroup(id: string): Promise<void> {
    await this.run(async (data, save) => {
      if (data.joinedGroupId === id) {
        delete data.joinedGroupId;
        await save();
      }
    });
  }

  async remove(groupId: string, deviceId: string): Promise<void> {
    await this.run(async (data, save) => {
      const { group, state } = await this.prepareTransition(data, groupId, save);
      await this.removeFromRoster(group, state, deviceId, save);
    });
  }

  async removeMember(groupId: string, accountId: string): Promise<void> {
    await this.run(async (data, save) => {
      const { group, state } = await this.prepareTransition(data, groupId, save);
      const current = await request<GroupRoster>(groupPath(groupId) + "/roster");
      const localDevices = nonempty(group.roster);
      if (current.epoch !== state.epoch || current.members.length !== localDevices.length
          || current.members.some(({ device_id }) => !localDevices.includes(device_id))) {
        throw new GroupEpochPending(groupId, state.epoch);
      }
      if (!current.accounts?.some(({ account_id }) => account_id === accountId)) return;
      const devices = new Set(current.members.filter(({ account_id }) => account_id === accountId)
        .map(({ device_id }) => device_id));
      if (devices.has(this.deviceId)) throw new Error("A removal must retain the publishing device.");
      if (!devices.size) {
        await request(groupPath(groupId) + "/accounts/" + encodeURIComponent(accountId), "DELETE");
        return;
      }
      await this.removeFromRoster(group, state, devices, save, accountId);
    });
  }

  async send(groupId: string, text: string): Promise<void> {
    await this.run(async (data, save) => {
      await this.syncData(data, save);
      await this.sendContent(this.find(data, groupId), { text }, save);
    });
  }

  attachmentLimits(groupId: string, signal?: AbortSignal) {
    return this.attachments.limits(groupId, signal);
  }

  async sendAttachments(
    groupId: string, text: string, files: readonly File[], options: AttachmentSendOptions = {},
  ): Promise<string> {
    const id = crypto.randomUUID();
    await this.withDraftLock(id, async () => {
      await this.run(async (data, save) => {
        if (!this.find(data, groupId).state) throw new Error("Membership in this group has ended.");
        (data.attachmentDrafts ??= []).push({ id, groupId, text });
        await save();
      });
      options.onDraft?.(id);
      // Browser storage and upload work happen outside the group ratchet lock.
      let staged: StagedAttachment[];
      try {
        staged = await this.attachments.stage(groupId, id, files, options);
      } catch (error) {
        await this.removeDraft(id).catch(() => {});
        throw error;
      }
      await this.run(async (data, save) => {
        this.findDraft(data, id).staged = staged;
        await save();
      });
      await this.finishAttachmentSend(id, options);
    });
    return id;
  }

  pendingAttachmentSends(groupId: string) {
    return this.run(async (data) => (data.attachmentDrafts ?? []).filter((draft) => draft.groupId === groupId)
      .map(({ id, text, staged }) => ({ id, text, ready: staged !== undefined,
        files: staged?.map(({ encryption }) => ({ name: encryption.filename, size: encryption.plaintext_bytes })) ?? [],
      })));
  }

  async resumeAttachmentSend(id: string, options: AttachmentSendOptions = {}): Promise<void> {
    await this.withDraftLock(id, () => this.finishAttachmentSend(id, options));
  }

  async cancelAttachmentSend(id: string): Promise<void> {
    await this.withDraftLock(id, async () => {
      const draft = await this.getUnpublishedDraft(id);
      if (draft) {
        for (const item of draft.staged ?? []) await this.attachments.cancel(item);
      }
      await this.removeDraft(id, Boolean(draft));
    });
  }

  downloadAttachment(
    groupId: string, descriptor: AttachmentDescriptor, write: (chunk: Uint8Array, partNumber: number) => void | Promise<void>,
    signal?: AbortSignal,
  ): Promise<void> {
    return this.attachments.download(groupId, descriptor, write, signal);
  }

  downloadAttachmentPart(groupId: string, descriptor: AttachmentDescriptor, index: number, signal?: AbortSignal) {
    return this.attachments.downloadPart(groupId, descriptor, index, signal);
  }

  async recoverSend(groupId: string, failedId: string): Promise<void> {
    if ((await this.pendingAttachmentSends(groupId)).some(({ id }) => id === failedId)) {
      return this.resumeAttachmentSend(failedId);
    }
    await this.run(async (data, save) => {
      await this.syncData(data, save);
      const group = this.find(data, groupId);
      const failed = group.history.find((item) => item.id === failedId && item.failed && item.index === null);
      if (failed && !failed.attachments?.length) await this.sendContent(group, failed, save, undefined, failed);
    });
  }

  private draftLock(id: string): string {
    return "group-chat-attachment:" + this.deviceId + ":" + id;
  }

  private async withDraftLock<T>(id: string, use: () => Promise<T>): Promise<T> {
    return await navigator.locks.request(this.draftLock(id), use);
  }

  private findDraft(data: ChatData, id: string): AttachmentDraft {
    const draft = data.attachmentDrafts?.find((item) => item.id === id);
    if (!draft) throw new Error("This attachment draft is unavailable.");
    return draft;
  }

  private getUnpublishedDraft(id: string): Promise<AttachmentDraft | undefined> {
    return this.run(async (data, save) => {
      const draft = data.attachmentDrafts?.find((item) => item.id === id);
      if (!draft) return undefined;
      const group = this.find(data, draft.groupId);
      // Resolve any ambiguous upload to the message archive before reusing or cancelling its attachments.
      if (group.outbox?.id === id) await this.flush(group, save);
      return group.history.some((entry) => entry.id === id && entry.index !== null) ? undefined : draft;
    });
  }

  private async finishAttachmentSend(id: string, options: AttachmentSendOptions): Promise<void> {
    const draft = await this.getUnpublishedDraft(id);
    if (!draft) {
      const accepted = await this.run(async (data) => data.groups.some((group) =>
        group.history.some((entry) => entry.id === id && entry.index !== null)));
      if (!accepted) throw new Error("This attachment draft is unavailable.");
      await this.removeDraft(id).catch(() => {});
      return;
    }
    if (!draft.staged) throw new Error("Local staging was interrupted. Cancel this draft and select the files again.");
    const attachments: AttachmentDescriptor[] = [];
    for (const [index, item] of draft.staged.entries()) {
      attachments.push(await this.attachments.upload(id, item, index, () => this.run(async (data, save) => {
        const saved = this.findDraft(data, id);
        if (!draft.staged) throw new Error("Missing local attachment staging state.");
        saved.staged = draft.staged;
        delete saved.protectedStage;
        await save();
      }), options));
    }
    options.signal?.throwIfAborted();
    await this.run(async (data, save) => {
      await this.syncData(data, save);
      const group = this.find(data, draft.groupId);
      const prior = group.history.find((item) => item.id === id);
      if (prior && prior.index !== null) return;
      options.signal?.throwIfAborted();
      options.onPublishing?.();
      await this.sendContent(group, { text: draft.text, attachments }, save, id, prior);
    });
    // Publication is already durable. Any local file removal failure can be retried on the next sync.
    await this.removeDraft(id).catch(() => {});
  }

  private async removeDraft(id: string, cancelled = false): Promise<void> {
    const exists = await this.run(async (data) => data.attachmentDrafts?.some((item) => item.id === id));
    if (!exists) return;
    await this.attachments.discard(id);
    await this.run(async (data, save) => {
      const draft = this.findDraft(data, id);
      if (cancelled) {
        const group = this.find(data, draft.groupId);
        group.history = group.history.filter((entry) => entry.id !== id || entry.index !== null);
      }
      data.attachmentDrafts = (data.attachmentDrafts ?? []).filter((item) => item.id !== id);
      await save();
    });
  }

  private async clearPublishedDrafts(): Promise<void> {
    const ids = await this.run(async (data) => (data.attachmentDrafts ?? []).filter((draft) =>
      data.groups.some((group) => group.id === draft.groupId
        && group.history.some((entry) => entry.id === draft.id && entry.index !== null))).map(({ id }) => id));
    for (const id of ids) {
      await navigator.locks.request(this.draftLock(id), { ifAvailable: true }, async (lock) => {
        if (lock) await this.removeDraft(id).catch(() => {});
      });
    }
  }

  private async sendContent(group: Group, content: MessageContent, save: Save, id: string = crypto.randomUUID(), failed?: History) {
    if (!group.state) throw new Error("Membership in this group has ended.");
    if (group.outbox) throw new Error("An earlier send is waiting for its archive receipt.");
    const status = await this.drain(group, save);
    const saved = group.state;
    const attachmentIds = content.attachments?.map(({ storage_id }) => storage_id) ?? [];
    const hasAttachments = attachmentIds.length > 0;
    if (status.revoked_device_ids.length || status.active_epoch !== saved.epoch || status.accepted >= status.limit
        || (!hasAttachments && failed && saved.epoch <= failed.epoch)) {
      throw new GroupEpochPending(group.id, saved.epoch);
    }
    const framed = hasAttachments || content.text.startsWith(messageContentPrefix);
    const plaintext = framed ? encodeMessageContent(group.id, content) : content.text;
    const { envelope, state } = this.security.encryptMessage(restore(saved), plaintext);
    const next = snapshot(state);
    group.outbox = { id, packet: {
      epoch: envelope.epoch, ciphertext: base64(envelope.ciphertext), encrypted_sender_data: base64(envelope.encryptedSenderData),
      ...(hasAttachments ? { attachment_ids: attachmentIds } : {}),
    }, ...(hasAttachments ? { next } : {}) };
    if (!hasAttachments) group.state = next;
    if (failed) group.history = group.history.filter((item) => item !== failed);
    group.history.push({ id, sender: this.deviceId, text: content.text, epoch: state.epoch, index: null,
      ...(content.attachments?.length ? { attachments: content.attachments } : {}) });
    await save();
    await this.flush(group, save);
    if (group.history.find((item) => item.id === id)?.failed) {
      throw new Error(hasAttachments ? "The attachment message was not accepted. Resume or cancel the draft."
        : "The epoch stopped accepting messages before this send. Sync to recover it.");
    }
    // Attachment sends report the archive receipt before any follow-up rotation request.
    if (!hasAttachments) await this.syncGroup(group, save);
  }

  sync(): Promise<ChatView> {
    if (this.activeSync) {
      this.syncAgain = true;
    } else {
      this.activeSync = this.reconcile();
    }
    return this.activeSync;
  }

  private async reconcile(): Promise<ChatView> {
    try {
      let view: ChatView;
      do {
        this.syncAgain = false;
        view = await this.syncOnce();
        await this.clearPublishedDrafts();
      } while (this.syncAgain);
      return view;
    } finally {
      this.activeSync = undefined;
    }
  }

  private syncOnce(): Promise<ChatView> {
    return this.run(async (data, save) => {
      let chatError = "";
      let refreshingGroups = true;
      let refreshingInvitations = false;
      this.enrollmentRetryAt = undefined;
      try {
        this.accountGroups = await request<AccountGroup[]>("/api/groups", "GET", undefined,
          AbortSignal.timeout(rotationRequestTimeout));
        refreshingGroups = false;
        await this.requestDeviceJoins(data, save, this.accountGroups);
        await this.syncData(data, save);
        refreshingInvitations = true;
        this.invitations = await request<Invitation[]>(invites);
        refreshingInvitations = false;
        await this.completeAccountInvitations(data, save);
        await this.completeDeviceJoins(data, save);
      } catch (error) {
        if (error instanceof BrowserAuthError && error.status === 401) throw error;
        if (transientRequestFailure(error)) {
          for (const group of this.rotationRetries.keys()) this.deferRotation(group);
          if (refreshingGroups || refreshingInvitations || data.offers.size > 0 || this.enrollmentRetryAt !== undefined
              || data.groups.some(({ publication }) => publication?.body.invitation_id || publication?.body.device_join_request_id)) {
            this.enrollmentRetryAt = performance.now() + 1_000;
          }
        } else {
          this.rotationRetries.clear();
          this.enrollmentRetryAt = undefined;
        }
        chatError = error instanceof Error ? error.message : "Could not sync group chat.";
      }
      const retryAt = Math.min(this.enrollmentRetryAt ?? Infinity, ...this.rotationRetries.values());
      return {
        groups: this.groupViews(data),
        invitations: this.invitations,
        ...(Number.isFinite(retryAt) ? { retryAt } : {}),
        ...(data.joinedGroupId ? { joinedGroupId: data.joinedGroupId } : {}),
        chatError,
      };
    });
  }

  private groupViews(data: ChatData): ChatView["groups"] {
    const groups: ChatView["groups"] = [];
    for (const group of data.groups) {
      const accountGroup = this.accountGroups?.find(({ group_id }) => group_id === group.id);
      if (group.state?.policy === "equal-member" && group.registered && this.accountGroups
          && accountGroup?.participation !== "enrolled") continue;
      const signingKeys = this.signingKeys(group);
      groups.push({
        id: group.id, name: group.name, epoch: group.state?.epoch ?? null, members: nonempty(group.roster),
        ...(signingKeys ? { signingKeys } : {}),
        canManage: this.canManage(group), policy: group.state?.policy,
        ...(group.joinedEpoch !== undefined ? { joinedEpoch: group.joinedEpoch } : {}),
        history: [...group.history].sort((a, b) => (a.index ?? Infinity) - (b.index ?? Infinity)),
      });
    }
    for (const group of this.accountGroups ?? []) {
      if (groups.some(({ id }) => id === group.group_id)) continue;
      groups.push({
        id: group.group_id, name: group.group_name, epoch: null, members: [], canManage: false,
        policy: "equal-member", history: [],
        waiting: group.participation === "approval_required" || group.participation === "device_required" ? "approval" : "joining",
      });
    }
    return groups;
  }

  private find(data: ChatData, id: string): Group {
    const group = data.groups.find((entry) => entry.id === id);
    if (!group) throw new Error("This group is unavailable on this device.");
    return group;
  }

  private async identity(id: string) {
    const peers = await request<{ user_id: string; signing_public_key_b64: string }[]>("/api/users");
    const match = peers.find((peer) => peer.user_id === id);
    if (!match) throw new Error("Membership signing identity is unavailable.");
    return { credential: new TextEncoder().encode(id), signingPublicKey: unbase64(match.signing_public_key_b64) };
  }

  private async register(group: Group, save: Save): Promise<void> {
    if (group.registered) return;
    if (!group.state) throw new Error("Missing initial group state.");
    const state = restore(group.state);
    await request(groupPath(group.id), "PUT", {
      group_name: group.name,
      ...(state.policy === "equal-member" ? {
        policy: state.policy, founder_leaf_public_key: base64(state.ratchetTree.getLeaf(0).publicKey),
      } : {}),
    });
    group.registered = true;
    await save();
  }

  private async flush(group: Group, save: Save): Promise<void> {
    if (!group.outbox) return;
    const { id, packet, next } = group.outbox;
    const entry = group.history.find((item) => item.id === id);
    if (!entry) throw new Error("Missing local outbox entry.");
    try {
      const receipt = await request<Receipt>(groupPath(group.id) + "/messages/" + id, "PUT", packet);
      if (receipt.message_id !== id || receipt.group_id !== group.id
          || !Number.isSafeInteger(receipt.transcript_index) || receipt.transcript_index < 1) {
        throw new Error("The message receipt did not match the saved send.");
      }
      if (next && group.state?.epoch === next.epoch) {
        // Commit only our staged sender step. Other leaves may have been drained while applying a delivery.
        const state = group.state;
        const sender = next.ratchets.find(([leaf]) => leaf === next.ownLeafIndex);
        const previous = state.ratchets.find(([leaf]) => leaf === state.ownLeafIndex);
        if (!sender) throw new Error("The saved attachment send is missing its sender ratchet.");
        if (!previous || previous[2] < sender[2]) {
          group.state = { ...state, ratchets: [...state.ratchets.filter(([leaf]) => leaf !== state.ownLeafIndex), sender] };
        }
      }
      entry.index = receipt.transcript_index;
      entry.accountSync = "pending";
    } catch (error) {
      if (!(error instanceof BrowserAuthError)
          || (!["epoch-closed", "epoch-full", "removal-required"].includes(error.archiveRejection ?? "")
            && !(next && error.archiveRejection === "attachment-unavailable"))) throw error;
      entry.failed = true;
    }
    group.outbox = null;
    await save();
  }

  private async drain(group: Group, save: Save): Promise<Batch> {
    const saved = group.state;
    if (!saved) throw new Error("Missing epoch state.");
    const batch = await request<Batch>(groupPath(group.id) + "/epochs/" + saved.epoch + "/messages");
    let state = restore(saved);
    for (const packet of batch.messages.sort((a, b) => a.transcript_index - b.transcript_index)) {
      if (packet.epoch !== state.epoch || packet.group_id !== group.id) throw new Error("Unexpected archive packet.");
      if (group.history.some((entry) => entry.id === packet.message_id)) continue;
      const decoded = this.security.decryptMessage(state, {
        groupId: group.id, epoch: packet.epoch,
        ciphertext: unbase64(packet.ciphertext), encryptedSenderData: unbase64(packet.encrypted_sender_data),
      });
      const sender = group.roster[decoded.senderLeafIndex];
      if (!sender) throw new Error("Message sender has no active leaf.");
      state = decoded.state;
      group.state = snapshot(state);
      const content = decodeMessageContent(group.id, decoded.plaintext, packet.attachment_ids);
      group.history.push({ id: packet.message_id, sender, ...content,
        index: packet.transcript_index, epoch: packet.epoch, accountSync: "pending" });
      await save();
    }
    return batch;
  }

  private accepted(group: Group, epoch: number): number {
    return group.history.filter((item) => item.epoch === epoch && item.index !== null).length;
  }

  private canManage(group: Group): boolean {
    return group.state !== null && group.roster[group.state.ownLeafIndex] === this.deviceId
      && (group.state.policy === "equal-member" || group.state.ownLeafIndex === 0);
  }

  private async prepareTransition(data: ChatData, groupId: string, save: Save) {
    await this.syncMembership(data, save);
    const group = this.find(data, groupId);
    if (!group.state || !this.canManage(group)) throw new Error("This device cannot advance the group epoch.");
    const batch = await this.drain(group, save);
    if (group.publication || batch.active_epoch !== group.state.epoch
        || batch.accepted !== this.accepted(group, group.state.epoch)) {
      throw new GroupEpochPending(groupId, group.state.epoch);
    }
    return { group, state: restore(group.state) };
  }

  private async removeFromRoster(
    group: Group, state: ManagedGroupState, target: string | ReadonlySet<string>, save: Save, accountId?: string,
  ): Promise<void> {
    const devices = typeof target === "string" ? new Set([target]) : target;
    const leaves: number[] = [];
    const roster = group.roster.map((id, index) => {
      if (id === null || !devices.has(id)) return id;
      leaves.push(index);
      return null;
    });
    const result = await this.security.removeMember(state, leaves.length === 1 ? leaves[0]! : leaves);
    await this.stage(group, result.state, result.commit, roster, save,
      accountId ? { removedAccountId: accountId } : undefined);
  }

  private async stage(
    group: Group, next: ManagedGroupState, commit: SignedCommit, roster: Roster, save: Save,
    transition?: { id: string; recipient: string; welcome: Welcome; deviceJoin?: true }
      | { rotationToken: string } | { removedAccountId: string },
  ): Promise<boolean> {
    const addition = transition && "id" in transition ? transition : undefined;
    const rotation = commit.proposals[0]?.action === "rotate";
    const payload = encodeCommit(commit);
    const deliveries: Delivery[] = nonempty(group.roster).map((id) => ({
      delivery_id: crypto.randomUUID(), recipient_user_id: id,
      kind: !roster.includes(id) ? "removed" : rotation ? "rotation" : "commit",
      payload: roster.includes(id) || next.policy === "equal-member" ? payload : "",
    }));
    if (addition) {
      deliveries.push({ delivery_id: crypto.randomUUID(), recipient_user_id: addition.recipient,
        kind: "welcome", payload: encodeWelcome(addition.welcome) });
    }
    group.publication = { next: snapshot(next), body: {
      member_user_ids: nonempty(roster), invitation_id: addition && !addition.deviceJoin ? addition.id : null,
      ...(addition?.deviceJoin ? { device_join_request_id: addition.id } : {}),
      ...(transition && "removedAccountId" in transition ? { removed_account_id: transition.removedAccountId } : {}),
      previous_message_count: this.accepted(group, next.epoch - 1),
      membership: { leaf_user_ids: roster, deliveries },
      ...(transition && "rotationToken" in transition ? { rotation_token: transition.rotationToken } : {}),
    } };
    await save();
    return this.publish(group, save);
  }

  private async publish(group: Group, save: Save): Promise<boolean> {
    const staged = group.publication;
    if (!staged) return false;
    const rotation = staged.next.policy === "equal-member"
      && staged.body.membership.deliveries.some((delivery) => delivery.kind === "rotation");
    try {
      await request(groupPath(group.id) + "/epochs/" + staged.next.epoch, "PUT", staged.body,
        rotation || staged.body.invitation_id || staged.body.device_join_request_id
          ? AbortSignal.timeout(rotationRequestTimeout) : undefined);
    } catch (error) {
      const joinChanged = staged.body.device_join_request_id && deviceJoinChanged(error);
      if (joinChanged || error instanceof BrowserAuthError
          && ["epoch-changed", "removal-required", "publication-upgrade", "rotation-turn"].includes(error.archiveRejection ?? "")) {
        group.publication = null;
        await save();
      }
      if (joinChanged) {
        this.enrollmentRetryAt = performance.now() + 1_000;
        return false;
      }
      if (rotation && transientRequestFailure(error)) {
        this.deferRotation(group.id);
        return false;
      }
      throw error;
    }
    group.roster = staged.body.membership.leaf_user_ids;
    group.state = staged.next;
    group.publication = null;
    this.rotationRetries.delete(group.id);
    await save();
    return true;
  }

  private async apply(data: ChatData, item: InboxItem, save: Save): Promise<void> {
    if (!data.applied.includes(item.delivery_id)) {
      const group = data.groups.find((entry) => entry.id === item.group_id);
      if (item.kind === "welcome") {
        const offer = [...data.offers.entries()].find(([, candidate]) => candidate.public.package_id === item.package_id);
        if (!offer || group?.state) return;
        const [invitation, key] = offer;
        const inviter = key.inviter;
        const publisher = item.committer_user_id ?? item.founder_user_id;
        let signerKey: string | undefined;
        let autoOpen = false;
        if (key.deviceJoin) {
          if (!key.deviceJoin.requestId) return;
          if (item.device_join_request_id !== key.deviceJoin.requestId || item.group_id !== key.deviceJoin.groupId
              || item.recipient_user_id !== this.deviceId || !item.committer_user_id || !item.committer_signing_public_key_b64) {
            throw new Error("Welcome does not match the device join.");
          }
          signerKey = item.committer_signing_public_key_b64;
          autoOpen = true;
        } else if (inviter) {
          if (item.invitation_id !== invitation || item.group_id !== inviter.groupId
              || item.recipient_user_id !== this.deviceId) {
            throw new Error("Welcome does not match the accepted invitation.");
          }
          const completed = await request<Invitation>(invites + "/" + invitation);
          if (completed.invitation_id !== invitation || completed.group_id !== item.group_id
              || completed.invitee_user_id !== this.deviceId || completed.joined_epoch !== item.epoch
              || completed.status !== "completed" || completed.policy !== "equal-member") {
            throw new Error("Welcome does not match the committed invitation.");
          }
          autoOpen = Boolean(completed.invitee_account_id);
          if (autoOpen) {
            if (completed.committer_user_id !== publisher || !completed.committer_signing_public_key_b64) {
              throw new Error("Welcome signer does not match the committed invitation.");
            }
            signerKey = completed.committer_signing_public_key_b64;
          }
          if (publisher === inviter.deviceId) {
            if (signerKey && signerKey !== inviter.signingPublicKey) throw new Error("Invitation signing key changed.");
            signerKey = inviter.signingPublicKey;
          }
          if (!signerKey) throw new Error("Welcome does not match the inviting device.");
        }
        const identity = signerKey ? {
          credential: new TextEncoder().encode(publisher), signingPublicKey: unbase64(signerKey),
        } : await this.identity(publisher);
        const joined = await this.security.joinGroup(decodeWelcome(item.payload),
          new PrivateKeyPackage(key.public.package_id, key.init, key.leaf), identity, {
            groupId: item.group_id, epoch: item.epoch, ownLeafIndex: item.leaf_user_ids.indexOf(this.deviceId),
            senderLeafIndex: item.leaf_user_ids.indexOf(publisher),
          });
        if (joined.policy !== (inviter || key.deviceJoin ? "equal-member" : "legacy")) {
          throw new Error("Welcome does not match the invitation policy.");
        }
        validateRoster(joined, item.leaf_user_ids, this.deviceId);
        const joinedGroup = newGroup(joined.groupId, joined.title, joined, item.leaf_user_ids, true);
        if (group) joinedGroup.history = group.history;
        joinedGroup.joinedEpoch = joined.epoch;
        if (autoOpen) data.joinedGroupId = joinedGroup.id;
        data.groups = data.groups.filter((entry) => entry !== group).concat(joinedGroup);
        data.offers.delete(invitation);
        if (key.deviceJoin || inviter) this.syncAgain = true;
      } else {
        const saved = group?.state;
        if (!group || !saved) return;
        if (item.epoch <= saved.epoch && (item.kind === "commit" || item.kind === "rotation")) {
          // This transition is already in the local durable snapshot.
        } else {
          if (item.epoch !== saved.epoch + 1) return;
          const batch = await this.drain(group, save);
          if (batch.active_epoch < item.epoch || batch.accepted !== this.accepted(group, saved.epoch)) return;
          const current = restore(group.state!);
          if (item.kind === "removed") {
            if (current.policy === "equal-member") {
              const commit = decodeCommit(item.payload);
              this.security.verifyRemoval(current, commit);
              validateTransitionRoster(group.roster, item.leaf_user_ids, commit);
            }
            group.state = null;
          } else {
            const commit = decodeCommit(item.payload);
            const updated = this.security.mergeCommit(current, await this.security.processCommit(current, commit));
            validateRoster(updated, item.leaf_user_ids, this.deviceId);
            validateTransitionRoster(group.roster, item.leaf_user_ids, commit);
            group.state = snapshot(updated);
          }
          group.roster = item.leaf_user_ids;
        }
      }
      data.applied.push(item.delivery_id);
      (data.pendingAcks ??= new Set()).add(item.delivery_id);
      await save();
    }
    await this.acknowledge(data, item.delivery_id, save);
  }

  private async acknowledge(data: ChatData, deliveryId: string, save: Save): Promise<void> {
    await request(inbox + "/" + deliveryId + "/ack", "PUT");
    if (data.pendingAcks?.delete(deliveryId)) await save();
  }

  private deferRotation(groupId: string, delay = rotationRetryDelay): void {
    this.rotationRetries.set(groupId, performance.now() + Math.max(100, Math.min(delay, 10_000)));
  }

  private rotationReady(group: Group, state: ManagedGroupState, batch: Batch): boolean {
    validateRoster(state, group.roster, this.deviceId);
    if (state.groupId !== group.id || !state.epochSecrets || state.transcriptHash.length !== 32
        || base64(state.requireActiveSigningKey(state.ownLeafIndex)) !== base64(this.security.signingPublicKey)) {
      throw new Error("The current group state does not match this device.");
    }
    if (batch.limit !== EPOCH_MESSAGE_LIMIT || batch.accepted !== EPOCH_MESSAGE_LIMIT || !state.rotationDue) return false;

    const saved = new Map(group.history.filter((message) => message.epoch === state.epoch && message.index !== null)
      .map((message) => [message.id, message.index]));
    const archived = new Set<string>();
    const archiveIndices = new Set<number>();
    for (const message of batch.messages) {
      if (!Number.isSafeInteger(message.transcript_index) || message.transcript_index < 1
          || saved.get(message.message_id) !== message.transcript_index) return false;
      archived.add(message.message_id);
      archiveIndices.add(message.transcript_index);
    }
    // An archive response may repeat a delivery. Only distinct, locally applied receipts count.
    return saved.size === EPOCH_MESSAGE_LIMIT && archived.size === EPOCH_MESSAGE_LIMIT
      && archiveIndices.size === EPOCH_MESSAGE_LIMIT;
  }

  private async requestRotation(group: Group, state: ManagedGroupState): Promise<string | null> {
    let turn: { token: string | null; retry_after_ms: number };
    try {
      turn = await request(groupPath(group.id) + "/epochs/" + state.epoch + "/rotation", "POST",
        { transcript_hash: base64(state.transcriptHash) }, AbortSignal.timeout(rotationRequestTimeout));
    } catch (error) {
      if (!transientRequestFailure(error)) throw error;
      this.deferRotation(group.id);
      return null;
    }
    if (turn.token === null && Number.isSafeInteger(turn.retry_after_ms) && turn.retry_after_ms > 0) {
      this.deferRotation(group.id, turn.retry_after_ms);
      return null;
    }
    if (typeof turn.token !== "string" || !turn.token) throw new Error("Invalid rotation authorization.");
    return turn.token;
  }

  private async syncGroup(group: Group, save: Save): Promise<void> {
    if (!group.state) this.rotationRetries.delete(group.id);
    while (group.state && !group.publication && !group.outbox) {
      const batch = await this.drain(group, save);
      this.rotationRetries.delete(group.id);
      const state = restore(group.state);
      const equal = state.policy === "equal-member";
      if (!this.canManage(group)) return;
      if (state.epoch !== batch.active_epoch || batch.accepted !== this.accepted(group, state.epoch)) {
        if (equal && (state.epoch < batch.active_epoch || batch.accepted === EPOCH_MESSAGE_LIMIT)) {
          this.deferRotation(group.id);
        }
        return;
      }
      const [revoked] = batch.revoked_device_ids;
      try {
        if (revoked) {
          await this.removeFromRoster(group, state, revoked, save);
        } else if (batch.accepted >= batch.limit) {
          let rotationToken: string | null = null;
          if (equal) {
            if (!this.rotationReady(group, state, batch)) {
              this.deferRotation(group.id);
              return;
            }
            rotationToken = await this.requestRotation(group, state);
            if (!rotationToken) return;
          }
          const result = await this.security.rotateEpoch(state);
          await this.stage(group, result.state, result.commit, group.roster, save,
            rotationToken ? { rotationToken } : undefined);
        } else {
          return;
        }
      } catch (error) {
        if (equal && equalEpochConflict(error)) {
          this.deferRotation(group.id);
          return;
        }
        if (!membershipConflict(error)) throw error;
        this.syncAgain = true;
        return;
      }
    }
  }

  private async syncMembership(data: ChatData, save: Save): Promise<void> {
    for (const id of data.pendingAcks ?? []) await this.acknowledge(data, id, save);
    for (const group of data.groups) {
      await this.register(group, save);
      try {
        await this.publish(group, save);
      } catch (error) {
        if (group.state?.policy === "equal-member" && equalEpochConflict(error)) {
          this.deferRotation(group.id);
        } else if (!membershipConflict(error)) {
          throw error;
        }
      }
      try {
        await this.flush(group, save);
      } catch (error) {
        // A removed device may lose permission to probe an ambiguous attachment receipt.
        // Keep that outbox available for reconciliation and still process membership removal.
        if (!group.outbox?.next || !(error instanceof BrowserAuthError) || error.status !== 403) throw error;
      }
    }
    const deliveries = await request<InboxItem[]>(inbox);
    for (const item of deliveries.sort((a, b) => a.epoch - b.epoch)) await this.apply(data, item, save);
  }

  private async syncData(data: ChatData, save: Save): Promise<void> {
    await this.syncMembership(data, save);
    for (const group of data.groups) {
      if (group.registered && group.state?.policy === "equal-member" && this.accountGroups
          && !this.accountGroups.some(({ group_id }) => group_id === group.id)) {
        this.rotationRetries.delete(group.id);
        continue;
      }
      await this.syncGroup(group, save);
    }
  }

  private async syncPersonalHistory(history: PersonalHistory): Promise<void> {
    await history.refresh();
    const pending = await this.run(async (data, save) => {
      const uploads: { groupId: string; id: string; packet: HistoryUpload }[] = [];
      let changed = false;
      for (const group of data.groups) {
        for (const entry of group.history) {
          if (entry.index === null || entry.accountSync === "synced") continue;
          if (!entry.accountSync || entry.accountSync === "pending") {
            entry.accountSync = await history.encrypt({
              id: entry.id, group: group.id, title: group.name, sender: entry.sender, text: entry.text, index: entry.index,
              ...(entry.attachments?.length ? { attachments: entry.attachments } : {}),
            });
            changed = true;
          }
          uploads.push({ groupId: group.id, id: entry.id, packet: entry.accountSync });
        }
      }
      if (changed) await save();
      return uploads;
    });
    const uploaded = new Map<string, Set<string>>();
    try {
      for (const { groupId, id, packet } of pending) {
        await history.upload(packet);
        const ids = uploaded.get(groupId) ?? new Set<string>();
        ids.add(id);
        uploaded.set(groupId, ids);
      }
    } finally {
      if (uploaded.size) await this.run(async (data, save) => {
        for (const group of data.groups) {
          const ids = uploaded.get(group.id);
          if (ids) for (const entry of group.history) {
            if (ids.has(entry.id)) entry.accountSync = "synced";
          }
        }
        await save();
      });
    }
    await history.restore();
  }
}

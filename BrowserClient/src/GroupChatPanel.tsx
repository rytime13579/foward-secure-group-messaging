import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { GroupChat, GroupEpochPending } from "./chat/groupChat";
import type { ChatView, HistoryView, Invitation } from "./chat/groupChat";
import { BrowserAuthError, request } from "./chat/browserAuth";
import type { BrowserSession } from "./chat/browserAuth";
import type { Person } from "./chat/people";
import { CreateGroupDialog } from "./CreateGroupDialog";
import { BrowserSignInRequests } from "./BrowserSignIn";
import { AttachmentComposer } from "./AttachmentComposer";
import { ReceivedMedia } from "./ReceivedMedia";
import { useAttachmentTransfers } from "./chat/useAttachmentTransfers";
import { GroupMembers } from "./GroupMembers";
import { HistoryRestore } from "./HistoryRestore";
import { Settings } from "./Settings";
import { connectLiveUpdates } from "./chat/liveUpdates";
import { conversationTimeline } from "./chat/conversationTimeline";
import { receiveApprovedHistory } from "./chat/approvedHistory";
import { getInvitationInbox, People, useRelationships } from "./People";
import { useVoiceCalls } from "./voice/useVoiceCalls";
import { VoiceCallButton, VoiceCallPanel, VoiceSettings, VoiceStatus } from "./VoiceCallPanel";
import { IncomingCallNotification } from "./IncomingCallNotification";

type WorkspacePage = "Friends" | "Inbox" | "Settings" | "Chat";
const waitingLabels = { approval: "Device approval required", joining: "Joining…" };

export function GroupChatPanel({ session, sessionEnded, accountError, children }: {
  session: BrowserSession;
  sessionEnded: () => void;
  accountError: string;
  children: ReactNode;
}) {
  const [chat, setChat] = useState<GroupChat>();
  const [view, setView] = useState<ChatView>({ groups: [], invitations: [] });
  const [history, setHistory] = useState<HistoryView>();
  const [historyStatus, setHistoryStatus] = useState<{ text: string; failed?: true }>();
  const [selected, select] = useState("");
  const [destination, navigate] = useState<WorkspacePage>();
  const [inviteFailures, setInviteFailures] = useState(new Map<string, { friend: Person; message: string }[]>());
  const thread = useRef<HTMLDivElement>(null);
  const followThread = useRef(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | GroupEpochPending>("");
  const [peopleUpdate, setPeopleUpdate] = useState(0);
  const [identities, setIdentities] = useState<{ groupId: string; names: Map<string, string> }>();
  const actionRunning = useRef(false);
  const relationships = useRelationships(peopleUpdate);
  const invitations = getInvitationInbox(session, view);
  const inboxCount = (relationships.data?.inbox.incoming.length ?? 0)
    + invitations.incoming.filter(({ canDecide }) => canDecide).length;
  const { username, device_id: deviceId, device_challenge: challenge } = session;
  const group = view.groups.find((item) => item.id === selected) ?? view.groups[0];
  const page = destination ?? (group ? "Chat" : "Friends");
  const groupId = group?.id;
  const visibleGroup = page === "Chat" ? groupId : undefined;
  const connection = useVoiceCalls(chat, session, sessionEnded, view.groups, visibleGroup);
  const voice = connection?.service;

  function openGroup(id: string) {
    select(id);
    navigate("Chat");
  }

  useEffect(() => {
    let mounted = true;
    void GroupChat.open(username, deviceId).then(async (service) => {
      if (!mounted) return;
      setChat(service);
      const next = await service.sync();
      if (mounted) setView(next);
    }).catch((problem: unknown) => {
      if (mounted) setError(problem instanceof Error ? problem.message : "Could not open chat.");
    });
    return () => { mounted = false; };
  }, [username, deviceId]);

  useEffect(() => {
    if (!chat || !deviceId) return;
    const controller = new AbortController();
    let timer: number | undefined;
    const active = () => !controller.signal.aborted;
    function restore() {
      if (!chat || !deviceId) return;
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]);
      void receiveApprovedHistory(username, deviceId, signal, () => {
        if (active()) setHistoryStatus({ text: "Syncing personal history…" });
      }).then((result) => {
        if (!active() || !result) return;
        if (result === "no_backup") {
          setHistoryStatus({ text: "No personal history backup" });
          return;
        }
        chat.useRecoveredHistory(result);
        setHistory({ version: result.version, messages: result.messages, error: "" });
        setHistoryStatus({ text: "Personal history synced" });
        void chat.syncHistory().then((next) => { if (active()) setHistory(next); });
      }).catch((problem: unknown) => {
        if (!active()) return;
        if (problem instanceof BrowserAuthError && problem.status === 401) {
          sessionEnded();
          return;
        }
        if (problem instanceof TypeError || (problem instanceof DOMException && problem.name === "TimeoutError")
          || (problem instanceof BrowserAuthError && (problem.status === 429 || problem.status >= 500))) {
          setHistoryStatus({ text: "Personal history sync paused. Retrying…" });
          timer = window.setTimeout(restore, 2_000);
          return;
        }
        const reason = problem instanceof BrowserAuthError ? problem.message : "This browser could not unlock the approved backup.";
        setHistoryStatus({ text: "Personal history sync failed. " + reason, failed: true });
      });
    }
    restore();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [chat, deviceId, username, sessionEnded]);

  useEffect(() => {
    if (!chat || !deviceId || !connection) return;
    let mounted = true;
    async function refresh() {
      if (!chat) return;
      try {
        const next = await chat.sync();
        if (mounted) setView(next);
        const nextHistory = await chat.syncHistory();
        if (mounted && nextHistory) setHistory(nextHistory);
      } catch {
        // The next reconnect or explicit sync retries durable work.
      }
    }
    const refreshPeople = () => setPeopleUpdate((value) => value + 1);
    const disconnect = connectLiveUpdates(deviceId, () => {
      refreshPeople();
      void refresh();
    }, sessionEnded, refreshPeople, connection.owner ? connection.service : undefined);
    return () => {
      mounted = false;
      disconnect();
    };
  }, [chat, deviceId, challenge, sessionEnded, connection]);

  useEffect(() => {
    const retryAt = view.retryAt;
    if (!chat || retryAt === undefined) return;
    let mounted = true;
    const timer = window.setTimeout(() => {
      void chat.sync().then(async (next) => {
        if (mounted) setView(next);
        const nextHistory = await chat.syncHistory();
        if (mounted && nextHistory) setHistory(nextHistory);
      }).catch((problem: unknown) => {
        if (mounted && problem instanceof BrowserAuthError && problem.status === 401) sessionEnded();
      });
    }, Math.max(0, retryAt - performance.now()));
    return () => {
      mounted = false;
      window.clearTimeout(timer);
    };
  }, [chat, view.retryAt, sessionEnded]);

  const joinedGroupId = view.joinedGroupId;
  const joinedGroupActive = view.groups.some((group) => group.id === joinedGroupId && group.epoch !== null);
  useEffect(() => {
    if (!chat || !joinedGroupId) return;
    if (joinedGroupActive) {
      select(joinedGroupId);
      navigate("Chat");
    }
    void chat.acknowledgeOpenedGroup(joinedGroupId).catch(() => {});
  }, [chat, joinedGroupId, joinedGroupActive]);

  async function perform(action: (service: GroupChat) => Promise<void>, report?: (message: string) => void) {
    if (!chat || actionRunning.current) return false;
    actionRunning.current = true;
    setBusy(true);
    setError("");
    try {
      await action(chat);
      setView(await chat.sync());
      void chat.syncHistory().then((next) => { if (next) setHistory(next); });
      setPeopleUpdate((value) => value + 1);
      return true;
    } catch (problem) {
      const message = problem instanceof Error ? problem.message : "The chat request failed.";
      if (report) report(message);
      else setError(problem instanceof GroupEpochPending ? problem : message);
      if (problem instanceof BrowserAuthError && problem.status === 401) {
        sessionEnded();
      } else if (problem instanceof GroupEpochPending ||
          (problem instanceof BrowserAuthError && problem.archiveRejection === "epoch-changed")) {
        await chat.sync().then(setView, (failure: unknown) => {
          if (failure instanceof BrowserAuthError && failure.status === 401) sessionEnded();
        });
      } else if (problem instanceof BrowserAuthError && problem.status === 409 && report) {
        await chat.sync().then(setView, () => {});
        setPeopleUpdate((value) => value + 1);
      }
      return false;
    } finally {
      actionRunning.current = false;
      setBusy(false);
    }
  }

  const mediaTransfers = useAttachmentTransfers(chat, () => {
    if (!chat) return;
    void chat.sync().then(setView, (problem: unknown) => {
      if (problem instanceof BrowserAuthError && problem.status === 401) sessionEnded();
    });
    void chat.syncHistory().then((next) => { if (next) setHistory(next); });
  }, sessionEnded);

  function submit(event: FormEvent<HTMLFormElement>, field: string, action: (service: GroupChat, value: string) => Promise<void>) {
    event.preventDefault();
    const form = event.currentTarget;
    const value = String(new FormData(form).get(field)).trim();
    if (value) void perform(async (service) => {
      await action(service, value);
      form.reset();
    });
  }

  const epoch = group?.epoch;
  const waiting = group?.waiting;
  useEffect(() => {
    if (page !== "Chat" || !groupId || waiting) return;
    const controller = new AbortController();
    void request<{ device_id: string; username: string }[]>(
      "/api/groups/" + encodeURIComponent(groupId) + "/sender-identities", "GET", undefined, controller.signal,
    ).then((senders) => {
      if (!controller.signal.aborted) setIdentities({
        groupId, names: new Map(senders.map(({ device_id, username }) => [device_id, username])),
      });
    }, () => {});
    return () => controller.abort();
  }, [groupId, epoch, waiting, page]);
  const senderNames = identities?.groupId === groupId ? identities?.names : undefined;
  const eligibleFriends = relationships.data?.friends.filter((friend) =>
    groupId && friend.invitable_group_ids.includes(groupId)) ?? [];
  const recovered = history?.messages;
  const timeline = useMemo(
    () => group && !group.waiting ? conversationTimeline(group, recovered) : [],
    [group, recovered],
  );
  const failedInvitations = groupId ? inviteFailures.get(groupId)?.filter(({ friend }) =>
    !view.invitations.some((item) => item.group_id === groupId && item.inviter_user_id === deviceId
      && item.invitee_account_id === friend.account_id)) : undefined;

  useLayoutEffect(() => {
    followThread.current = true;
  }, [groupId]);

  useLayoutEffect(() => {
    const list = thread.current;
    if (page === "Chat" && list && followThread.current) list.scrollTop = list.scrollHeight;
  }, [groupId, timeline, page]);

  async function inviteGroupFriends(service: GroupChat, id: string, invitees: Person[]) {
    const failures: { friend: Person; message: string }[] = [];
    for (const friend of invitees) {
      try {
        await service.inviteFriend(id, friend.account_id);
      } catch (problem) {
        if (problem instanceof BrowserAuthError && problem.status === 401) throw problem;
        failures.push({ friend, message: problem instanceof Error ? problem.message : "Could not send invitation." });
      }
    }
    setInviteFailures((current) => {
      const next = new Map(current);
      if (failures.length) next.set(id, failures);
      else next.delete(id);
      return next;
    });
  }

  function createGroup(name: string, id: string, invitees: Person[], report: (message: string) => void) {
    return perform(async (service) => {
      const created = await service.create(name, id);
      select(created);
      navigate("Chat");
      if (invitees.length) await inviteGroupFriends(service, created, invitees);
    }, report);
  }

  const actionError = error instanceof GroupEpochPending
    ? (group?.id === error.groupId && group.epoch === error.epoch ? error.message : "")
    : error;
  const chatError = actionError || view.chatError;
  return (
    <div className="workspace-layout" data-page={page}>
      <aside className="workspace-sidebar" aria-label="Workspace sidebar">
        <div className="workspace-brand"><span aria-hidden="true">G</span> Group Chat</div>
        <nav aria-label="Workspace">
          {(["Friends", "Inbox"] as const).map((item) => (
            <button key={item} type="button" aria-current={page === item ? "page" : undefined}
              aria-description={item === "Inbox" && inboxCount > 0 ? inboxCount + " awaiting your response" : undefined}
              onClick={() => navigate(item)}>
              {item}
              {item === "Inbox" && inboxCount > 0 && (
                <span className="inbox-count" aria-hidden="true">{inboxCount}</span>
              )}
            </button>
          ))}
        </nav>
        <section className="group-sidebar">
          <div className="group-heading">
            <h2>Groups</h2>
            <CreateGroupDialog friends={relationships.data?.friends} busy={!chat || busy} create={createGroup} />
          </div>
          <nav aria-label="Groups">
            {view.groups.map((item) => (
              <button key={item.id} type="button" value={item.id}
                aria-label={item.name}
                aria-description={item.waiting ? waitingLabels[item.waiting] : undefined}
                aria-current={page === "Chat" && groupId === item.id ? "page" : undefined}
                onClick={() => openGroup(item.id)}>
                {item.name}
                {item.waiting && <small className="group-participation">{waitingLabels[item.waiting]}</small>}
              </button>
            ))}
          </nav>
        </section>
        <footer className="workspace-profile" aria-label="Profile">
          <span className="workspace-avatar" aria-hidden="true">{username.slice(0, 2).toUpperCase()}</span>
          <strong>{username}</strong>
          <button className="settings-button" type="button" aria-label="Settings" title="Settings"
            aria-current={page === "Settings" ? "page" : undefined} onClick={() => navigate("Settings")}>
            <span aria-hidden="true">⚙</span>
          </button>
        </footer>
      </aside>
      <div className="workspace">
        <header className="workspace-header">
          <h1>{page === "Chat" ? group?.name : page}</h1>
          {visibleGroup && voice && <VoiceCallButton voice={voice} groupId={visibleGroup} />}
          <button type="button" disabled={!chat || busy} onClick={() => void perform(async () => {})}>Sync chat</button>
        </header>
        <main className="workspace-content">
          {voice && <VoiceStatus voice={voice} selected={visibleGroup} open={openGroup} />}
          {voice && <IncomingCallNotification voice={voice} open={openGroup} />}
          {accountError && <p className="workspace-alert" role="alert">{accountError}</p>}
          {chatError && <p className="workspace-alert" role="alert">{chatError}</p>}
          {deviceId && <BrowserSignInRequests account={username} deviceId={deviceId} update={peopleUpdate}
            settings={page === "Settings"} />}
          {historyStatus && <p className="workspace-alert" aria-label="Personal history sync"
            role={historyStatus.failed ? "alert" : "status"}>{historyStatus.text}</p>}
          <People page={page === "Friends" || page === "Inbox" ? page : undefined}
            openInbox={() => navigate("Inbox")} groups={view.groups} relationships={relationships}
            invitations={invitations} chatBusy={!chat || busy}
            invite={(id, accountId, report) => perform((service) => service.inviteFriend(id, accountId), report)}
            actOnInvitation={(action: "accept" | "decline" | "enroll", invitation: Invitation, report) =>
              perform((service) => service[action](invitation), report)} />
          <Settings visible={page === "Settings"} deviceId={deviceId} sessionEnded={sessionEnded}
            account={<>{voice && <VoiceSettings voice={voice} />}{children}</>}>
            <fieldset disabled={!chat || busy}>
              <section className="people-panel" aria-label="Personal history">
                <h2>Personal history</h2>
                {history ? (
                  <>
                    <p>History key version {history.version}</p>
                    {history.error && <p role="alert">{history.error}</p>}
                    <button onClick={() => void perform((service) => service.rotateHistory())}>Rotate history key</button>
                    <ol aria-label="Saved messages">
                      {history.messages.map((message) => (
                        <li key={message.group + "/" + message.id}>
                          <strong>{message.title}</strong>{" "}<span>{message.text}</span>
                          {page === "Settings" && chat && message.attachments?.map((attachment) => (
                            <ReceivedMedia key={attachment.storage_id} chat={chat} groupId={message.group}
                              value={attachment} autoImages={false} />
                          ))}
                        </li>
                      ))}
                    </ol>
                  </>
                ) : (
                  <form onSubmit={(event) => {
                    event.preventDefault();
                    const form = event.currentTarget;
                    const passphrase = String(new FormData(form).get("history-passphrase"));
                    form.reset();
                    void perform((service) => service.unlockHistory(passphrase));
                  }}>
                    <label>History passphrase <input name="history-passphrase" type="password" minLength={12} required autoComplete="off" /></label>
                    <button>Unlock personal history</button>
                  </form>
                )}
              </section>
              {chat && <HistoryRestore key={history ? "unlocked" : "locked"} account={username}
                unlocked={Boolean(history)}
                restore={async (secret) => {
                  await chat.recoverHistory(secret);
                  setHistory(await chat.syncHistory());
                }}
                recoverySecret={() => chat.historyRecoverySecret()} />}
            </fieldset>
          </Settings>
          {group?.waiting && page === "Chat" && (
            <section className="people-panel group-access" aria-label="Group participation">
              <p role="status">{waitingLabels[group.waiting]}</p>
              {group.waiting === "approval" && (
                <p>Open Manage devices on an approved browser to approve this one.</p>
              )}
            </section>
          )}
          {group && !group.waiting && (
            <div className="chat-layout" hidden={page !== "Chat"}>
              <section key={group.id} className="conversation" aria-label="Conversation">
                {voice && page === "Chat" && <VoiceCallPanel voice={voice} groupId={group.id} />}
                <p className="chat-epoch">{group.epoch === null ? "Membership ended" : "Epoch " + group.epoch}</p>
                <div className="thread" ref={thread} tabIndex={0} onScroll={(event) => {
                  const list = event.currentTarget;
                  followThread.current = list.scrollHeight - list.scrollTop - list.clientHeight < 24;
                }}>
                  {timeline.length === 0 && <p>No messages yet.</p>}
                  <ol aria-label="Messages" aria-live="polite">
                    {timeline.map((entry) => (
                      <li key={entry.id}>
                        <strong>{senderNames?.get(entry.sender) ?? (entry.sender === deviceId ? username : "Device " + entry.sender)}</strong>
                        <p><span>{entry.text}</span>{entry.failed ? " (not sent)" : entry.index === null ? " (pending)" : ""}</p>
                        {page === "Chat" && chat && entry.index !== null && entry.attachments?.map((attachment) => (
                          <ReceivedMedia key={attachment.storage_id} chat={chat} groupId={group.id} value={attachment} />
                        ))}
                        {entry.failed && !entry.attachments?.length && group.epoch !== null && group.epoch > entry.epoch && (
                          <button type="button" disabled={busy} onClick={() => void perform((service) => service.recoverSend(group.id, entry.id))}>
                            Recover send
                          </button>
                        )}
                      </li>
                    ))}
                  </ol>
                </div>
                <AttachmentComposer chat={chat} groupId={group.id} busy={busy} canSend={group.epoch !== null}
                  revision={timeline.length} transfers={mediaTransfers}
                  sendText={(text) => perform((service) => service.send(group.id, text))} />
              </section>
              <section className="member-panel" aria-labelledby="members-heading">
                <GroupMembers key={"members-" + group.id} group={group} session={session} active={page === "Chat"}
                  update={peopleUpdate} busy={busy}
                  removeMember={(id) => void perform((service) => service.removeMember(group.id, id))}
                  removeDevice={(id) => void perform((service) => service.remove(group.id, id))} />
                {failedInvitations && failedInvitations.length > 0 && (
                  <section className="invite-failures" aria-labelledby="invite-failures-title">
                    <h3 id="invite-failures-title">Invitations to retry</h3>
                    <ul className="people-list">
                      {failedInvitations.map(({ friend, message }) => (
                        <li key={friend.account_id}><strong>@{friend.username}</strong><span>{message}</span></li>
                      ))}
                    </ul>
                    <button type="button" disabled={busy || !group.canManage} onClick={() => void perform((service) =>
                      inviteGroupFriends(service, group.id, failedInvitations.map(({ friend }) => friend)))}>
                      Retry invitations
                    </button>
                  </section>
                )}
                {group.canManage && (
                  <form key={group.id} className="member-invite" onSubmit={(event) => submit(event, "target",
                    (service, value) => group.policy === "equal-member"
                      ? service.inviteFriend(group.id, value) : service.inviteDevice(group.id, value))}>
                    {group.policy === "equal-member" ? (
                      <label>Friend to invite <select name="target" required defaultValue="" disabled={busy || !eligibleFriends.length}>
                        <option value="" disabled>Select a friend</option>
                        {eligibleFriends.map((friend) => <option key={friend.account_id} value={friend.account_id}>{friend.username}</option>)}
                      </select></label>
                    ) : <label>Device ID <input name="target" required disabled={busy} /></label>}
                    <button disabled={busy || (group.policy === "equal-member" && !eligibleFriends.length)}>
                      {group.policy === "equal-member" ? "Invite friend" : "Invite device"}
                    </button>
                  </form>
                )}
              </section>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}

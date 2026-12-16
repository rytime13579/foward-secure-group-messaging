import { createRoot } from "react-dom/client";
import { VoiceCallButton, VoiceCallPanel } from "../src/VoiceCallPanel";
import { VoiceCallService } from "../src/voice/voiceCallService";
import { VoiceRoom } from "../src/voice/voiceDirectory";

// Presentation-only stress fixture. No account data, signaling or capture.
const self = { username: "visitor", device_id: "visitor", account_id: crypto.randomUUID() };
const voice = new VoiceCallService(self, () => { throw new Error("Unexpected signaling"); }, () => {});
const room = new VoiceRoom({ id: "design", name: "Design team", policy: "equal-member", epoch: 5,
  signingKeys: new Map() });
const callId = crypto.randomUUID();
const since = new Date(Date.now() - 383_000).toISOString();
voice.directory.rooms.set("design", room);
voice.owner = voice.directory.online = room.ready = true;
const root = createRoot(document.body.appendChild(document.createElement("div")));

export function render(count: number) {
  const people = Array.from({ length: count }, (_, i) => ({
    account_id: crypto.randomUUID(), device_id: "browser-" + i, connected: i % 4 !== 3,
    generation: crypto.randomUUID(), joined_at: since, username: i === 2 ? "a-long-username-for-wrapping" : "speaker-" + (i + 1),
  }));
  room.calls = [{ call_id: callId, group_id: "design", slot: 1, created_at: since, status: "active",
    participant_count: count, participant_limit: 64, dismissed: true, participation: null }];
  room.participants.set(callId, people);
  root.render(
    <div className="workspace-layout" data-page="Chat">
      <aside className="workspace-sidebar">
        <div className="workspace-brand"><span>G</span> Group Chat</div>
        <nav><button>Friends</button><button>Inbox</button></nav>
        <section className="group-sidebar"><div className="group-heading"><h2>Groups</h2></div>
          <nav><button aria-current="page">Design team</button></nav>
        </section>
      </aside>
      <div className="workspace">
        <header className="workspace-header">
          <h1>Design team</h1><VoiceCallButton voice={voice} groupId="design" /><button>Sync chat</button>
        </header>
        <main className="workspace-content">
          <div className="chat-layout">
            <section className="conversation">
              <VoiceCallPanel voice={voice} groupId="design" />
              <p className="chat-epoch">Epoch 5</p>
              <div className="thread"><ol>{people.map(({ username }, i) =>
                <li key={username}><strong>{username}</strong><p>Review item {i + 1}</p></li>)}</ol></div>
              <form className="composer"><div className="composer-controls">
                <button>Attach files</button><input placeholder="Write a message" /><button>Send</button>
              </div></form>
            </section>
            <section className="member-panel"><h2>Members</h2></section>
          </div>
        </main>
      </div>
    </div>
  );
}

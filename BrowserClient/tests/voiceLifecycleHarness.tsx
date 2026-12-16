import { StrictMode, useEffect } from "react";
import { createRoot } from "react-dom/client";
import type { ChatView } from "../src/chat/groupChat";
import { IncomingCallNotification } from "../src/IncomingCallNotification";
import { useVoiceCalls } from "../src/voice/useVoiceCalls";
import type { VoiceCallService } from "../src/voice/voiceCallService";

// The authenticated HTTPS suite runs the production build. Use a development
// React root here to actually exercise Strict Mode's effect setup and cleanup.
const session = { device_id: "browser-observer", account_id: "00000000-0000-4000-8000-000000000001",
  username: "observer", device_challenge: "" };
const chat = { signVoiceSignal() { throw new Error("Unexpected signing"); } };
const groups: ChatView["groups"] = Array.from({ length: 10 }, (_, i) => ({
  id: "room" + i, name: "Group" + i + "-".repeat(72), epoch: 0, policy: "equal-member",
  canManage: true, members: [session.device_id], history: [],
  signingKeys: new Map([[session.device_id, new Uint8Array(32)]]),
}));
function unexpected(): never { throw new Error("Unexpected action"); }
let current: VoiceCallService | undefined;
let mounts = 0;
let cleanups = 0;

function TestWorkspace() {
  useEffect(() => {
    mounts++;
    return () => { cleanups++; };
  }, []);
  const connection = useVoiceCalls(chat, session, unexpected, groups, undefined);
  useEffect(() => {
    if (!connection?.owner || !connection.service) return;
    const voice = connection.service;
    current = voice;
    voice.connected(unexpected, unexpected);
    return () => { voice.disconnected(); current = undefined; };
  }, [connection]);
  return connection?.service ? <IncomingCallNotification voice={connection.service} open={unexpected} /> : null;
}

const root = createRoot(document.body.appendChild(document.createElement("div")));
root.render(<StrictMode><TestWorkspace /></StrictMode>);

export function counts() { return { mounts, cleanups }; }

export function heartbeat() { current?.sync(true); }

export function repeatStart() {
  if (!current) throw new Error("Missing voice owner");
  const room = current.directory.rooms.get("room0");
  const id = room?.calls[0]?.call_id;
  if (!id) throw new Error("No call");
  for (let i = 0; i < 50; i++) {
    current.message(JSON.stringify({ type: "voice.call.started", group_id: "room0", call_id: id }));
  }
}

export function unmount() { root.unmount(); }

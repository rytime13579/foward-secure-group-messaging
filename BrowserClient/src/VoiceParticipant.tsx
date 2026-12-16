import { VoiceIcon } from "./VoiceIcon";
import type { VoiceSession } from "./voice/voiceSession";
import type { VoicePeer } from "./voice/voiceTypes";

const labels = {
  connected: "Connected", connecting: "Connecting…", reconnecting: "Reconnecting…",
  failed: "Connection failed", blocked: "Audio paused",
};

export function VoiceParticipant({ peer, session, localId }: {
  peer: VoicePeer; session: VoiceSession | undefined; localId: string;
}) {
  const self = peer.device_id === localId;
  const muted = self && session?.audio.muted;
  const state = session?.status(peer.device_id);
  const speaking = session?.phase === "active" && (self || state === "connected")
    && !muted && session.audio.speaking.has(peer.device_id);
  function status() {
    if (!session) return peer.connected ? "Signaling ready" : "Connecting…";
    if (session.phase === "reconnecting") return "Reconnecting…";
    if (self && session.phase === "active") return muted ? "Muted" : "Microphone on";
    if (state) return labels[state];
    return peer.connected ? "Connecting…" : "Waiting for signal";
  }
  return (
    <li className="voice-person" data-speaking={Boolean(speaking)}>
      <span className="workspace-avatar" aria-hidden="true">{peer.username.slice(0, 2).toUpperCase()}</span>
      <div>
        <strong title={peer.username}>@{peer.username}{self && " (you)"}</strong>
        <span className="voice-person-state">
          {speaking ? <><VoiceIcon name="speaking" /> Speaking</> : <>{muted && <VoiceIcon name="muted" />}{status()}</>}
        </span>
      </div>
    </li>
  );
}

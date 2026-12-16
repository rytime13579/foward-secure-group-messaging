import { useEffect, useState } from "react";
import { VoiceIcon } from "./VoiceIcon";
import { VoiceParticipant } from "./VoiceParticipant";
import { useVoiceView } from "./voice/useVoiceCalls";
import type { VoiceCallService } from "./voice/voiceCallService";
import type { VoiceSession } from "./voice/voiceSession";

interface GroupProps { voice: VoiceCallService; groupId: string }

function Elapsed({ since }: { since: string }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  const elapsed = Math.max(0, Math.floor((now - Date.parse(since)) / 1000));
  const parts = [Math.floor(elapsed / 60) % 60, elapsed % 60];
  if (elapsed >= 3600) parts.unshift(Math.floor(elapsed / 3600));
  return <time aria-label="Call duration" dateTime={"PT" + elapsed + "S"}>
    <VoiceIcon name="time" />{parts.map((value) => String(value).padStart(2, "0")).join(":")}
  </time>;
}

export function VoiceCallButton({ voice, groupId }: GroupProps) {
  const { directory, session } = useVoiceView(voice);
  const room = directory.rooms.get(groupId);
  const current = session?.groupId === groupId ? session : undefined;
  const target = room?.calls.find((call) => call.participation || call.participant_count < call.participant_limit)
    ?? room?.calls[0];
  const label = current ? (current.phase === "active" ? "In call" : "Connecting...") : target ? "Join call" : "Call";
  const title = !voice.owner ? "Voice is available in another tab" : !room ? "Group device approval is required"
    : !directory.online ? "Connecting to voice" : session && !current ? "Leave your current call first" : label;
  return (
    <button className="voice-header" type="button" title={title} disabled={!room || !voice.canEnter(room, target)}
      onClick={() => { if (room) void voice.enter(room, target); }}>
      <VoiceIcon name="phone" />{label}
    </button>
  );
}

function Controls({ voice, session }: { voice: VoiceCallService; session: VoiceSession }) {
  const muted = session.audio.muted;
  const states = [...session.peers.values()].map((peer) => peer.status);
  return (
    <div className="voice-actions">
      {(states.includes("blocked") || session.audio.blocked) &&
        <button type="button" onClick={() => voice.enableSounds()}>Enable audio</button>}
      {states.includes("failed") && <button type="button" onClick={() => session.restart()}>Retry audio</button>}
      <button type="button" onClick={() => voice.mute()} aria-pressed={muted}>
        <VoiceIcon name={muted ? "muted" : "mic"} />{muted ? "Unmute" : "Mute"}
      </button>
      <button className="voice-danger" type="button" onClick={() => voice.leave()}>
        <VoiceIcon name="leave" />Leave call
      </button>
    </div>
  );
}

export function VoiceCallPanel({ voice, groupId }: GroupProps) {
  const { directory, session, self } = useVoiceView(voice);
  const [selected, select] = useState("");
  const room = directory.rooms.get(groupId);
  if (!room?.calls.length) return null;
  const local = session?.groupId === groupId ? session : undefined;
  const call = room.calls.find((item) => item.call_id === (local?.callId ?? selected)) ?? room.calls[0]!;
  const joined = local?.callId === call.call_id ? local : undefined;
  const peers = room.participants.get(call.call_id) ?? [];
  const connected = joined?.phase === "active" ? 1 + peers.filter((p) => joined.status(p.device_id) === "connected").length : 0;
  const free = Array.from({ length: room.limit }, (_, i) => i + 1).find((n) => !room.calls.some((c) => c.slot === n));
  const full = call.participant_count >= call.participant_limit && !call.participation;
  return (
    <section className="voice-panel" aria-label="Voice call">
      {room.limit > 1 && !local && (room.calls.length > 1 || free) && (
        <div className="voice-slots">
          {room.calls.map((item) => <button type="button" key={item.call_id} aria-pressed={call.slot === item.slot}
            onClick={() => select(item.call_id)}>Call {item.slot} · {item.participant_count}</button>)}
          {free && <button type="button" disabled={!voice.canEnter(room)}
            onClick={() => void voice.enter(room, undefined, free)}>Start another call</button>}
        </div>
      )}
      <div className="voice-top">
        <div>
          <div className="voice-heading">
            <span className="voice-dot" />
            <h2>Voice call{room.calls.length > 1 && " " + call.slot}</h2>
            <Elapsed since={call.created_at} />
          </div>
          <div className="voice-meta">
            <VoiceIcon name="people" />
            {call.participant_count} {call.participant_count === 1 ? "participant" : "participants"}
            {joined && <> · {joined.phase === "active" ? connected + " connected" :
              joined.phase === "reconnecting" ? "Reconnecting…" : "Connecting…"}</>}
            {full && " · Full"}
            {joined?.relayOnly && " · Relay only"}
          </div>
        </div>
        {joined ? <Controls voice={voice} session={joined} /> : (
          <button type="button" className="primary" disabled={!voice.canEnter(room, call)}
            onClick={() => void voice.enter(room, call)}><VoiceIcon name="phone" />Join call</button>
        )}
      </div>
      {peers.length > 0 && (
        <ul className="voice-people" aria-label="Call participants">
          {peers.map((peer) => <VoiceParticipant key={peer.generation} peer={peer} localId={self.device_id} session={joined} />)}
        </ul>
      )}
    </section>
  );
}

export function VoiceStatus({ voice, selected, open }: {
  voice: VoiceCallService; selected: string | undefined; open: (id: string) => void;
}) {
  const { session, directory, error } = useVoiceView(voice);
  const room = session && directory.rooms.get(session.groupId);
  const compact = session && (selected !== session.groupId || !room?.calls.some((call) => call.call_id === session.callId));
  return (
    <>
      {compact && session && (
        <section className="voice-compact" aria-label="Current call">
          <button type="button" className="voice-return" onClick={() => open(session.groupId)}>
            <VoiceIcon name="phone" />
            {session.phase === "active" ? "Return to call" : session.phase === "connecting" ? "Connecting…" : "Reconnecting…"}
            {room && " · " + room.group.name}
          </button>
          <Controls voice={voice} session={session} />
        </section>
      )}
      {error && <div className="workspace-alert voice-alert" role="alert">{error}
        <button type="button" onClick={() => voice.clearError()}>Dismiss</button>
      </div>}
    </>
  );
}

export function VoiceSettings({ voice }: { voice: VoiceCallService }) {
  const { relayOnly, session } = useVoiceView(voice);
  return (
    <section className="people-panel voice-settings" aria-label="Voice calls">
      <h2>Voice calls</h2>
      <label><input type="checkbox" checked={relayOnly} disabled={Boolean(session)}
        onChange={(event) => voice.privacy(event.target.checked)} />Relay only</label>
      <p>Route audio through TURN to keep your IP address private from other callers. Set this before joining.
        A working relay is required.</p>
      {!voice.owner && <p>Another tab owns voice calls on this device. Close it to use voice here.</p>}
    </section>
  );
}

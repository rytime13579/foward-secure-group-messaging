import { VoiceIcon } from "./VoiceIcon";
import { useVoiceView } from "./voice/useVoiceCalls";
import type { VoiceCallService } from "./voice/voiceCallService";

export function IncomingCallNotification({ voice, open }: { voice: VoiceCallService; open: (id: string) => void }) {
  const { incoming, soundBlocked } = useVoiceView(voice);
  if (!incoming.length) return null;
  return (
    <div className="voice-notifications" aria-live="polite">
      {incoming.map(({ room, call }) => {
        const caller = call.creator_device_id && room.roster.get(call.creator_device_id);
        return (
          <section key={call.call_id} aria-label="Incoming group call" className="voice-incoming">
            <span className="voice-bell"><VoiceIcon name="ring" /></span>
            <div>
              <h2>Incoming group call</h2>
              <p>{caller && <>@{caller.username} is calling in </>}<strong>{room.group.name}</strong>
                {room.calls.length > 1 && " · Call " + call.slot}</p>
            </div>
            <div className="voice-actions">
              <button type="button" className="primary" disabled={!voice.canEnter(room, call)}
                onClick={() => void voice.enter(room, call).then((joined) => { if (joined) open(room.group.id); })}>
                <VoiceIcon name="phone" /> Accept
              </button>
              <button type="button" className="voice-danger" onClick={() => void voice.decline(room, call.call_id)}>
                <VoiceIcon name="leave" /> Decline
              </button>
            </div>
            {voice.session ? <small>Leave your current call to accept.</small> :
              call.participant_count >= call.participant_limit && <small>This call is full.</small>}
          </section>
        );
      })}
      {soundBlocked && <button type="button" onClick={() => voice.enableSounds()}>Enable call sounds</button>}
    </div>
  );
}

import { useEffect, useState, useSyncExternalStore } from "react";
import type { BrowserSession } from "../chat/browserAuth";
import type { ChatView, GroupChat } from "../chat/groupChat";
import { VoiceCallService } from "./voiceCallService";
import { electVoiceOwner } from "./voiceOwner";

interface Connection {
  service?: VoiceCallService;
  owner: boolean;
}

export function useVoiceCalls(chat: Pick<GroupChat, "signVoiceSignal"> | undefined, session: BrowserSession, sessionEnded: () => void,
  groups: ChatView["groups"], selected: string | undefined) {
  const { device_id, account_id, username } = session;
  const [connection, setConnection] = useState<Connection>();
  const [restore, setRestore] = useState(0);

  useEffect(() => {
    if (!chat || !device_id) return;
    if (!account_id) { setConnection({ owner: false }); return; }
    const service = new VoiceCallService({ device_id, account_id, username }, (signal) => chat.signVoiceSignal(signal),
      sessionEnded);
    const release = electVoiceOwner(device_id, (owner) => {
      service.setOwner(owner);
      setConnection({ owner, service });
    });
    const close = () => { service.dispose(); release(); };
    const resume = (event: PageTransitionEvent) => { if (event.persisted) setRestore((count) => count + 1); };
    window.addEventListener("pagehide", close);
    window.addEventListener("pageshow", resume);
    return () => {
      window.removeEventListener("pagehide", close);
      window.removeEventListener("pageshow", resume);
      close();
    };
  }, [chat, device_id, account_id, username, sessionEnded, restore]);

  useEffect(() => {
    connection?.service?.update(groups, selected);
  }, [connection, groups, selected]);

  return connection;
}

// Speech transitions shouldn't rerender the message archive or the composer.
export function useVoiceView(service: VoiceCallService) {
  useSyncExternalStore(service.subscribe, service.snapshot);
  return service;
}

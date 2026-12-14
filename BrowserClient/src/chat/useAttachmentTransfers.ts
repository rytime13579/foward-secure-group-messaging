import { useEffect, useRef, useState } from "react";
import { BrowserAuthError } from "./browserAuth";
import { AttachmentUploadUnavailable } from "./attachmentClient";
import type { AttachmentProgress } from "./attachmentClient";
import type { AttachmentSendOptions, GroupChat } from "./groupChat";

export interface TransferFile {
  name: string;
  size: number;
}

export interface AttachmentTransfer {
  files: readonly TransferFile[];
  progress?: AttachmentProgress;
  phase: "working" | "publishing" | "cancelling" | "done" | "failed";
  message: string;
  draftId?: string;
  retry?: { text: string; files: readonly File[] };
}

export function useAttachmentTransfers(chat: GroupChat | undefined, refresh: () => void, sessionEnded: () => void) {
  const [transfers, setTransfers] = useState(new Map<string, AttachmentTransfer>());
  const active = useRef(new Map<string, { controller: AbortController; cancel: boolean; publishing: boolean }>());

  useEffect(() => {
    const jobs = active.current;
    setTransfers(new Map());
    return () => {
      for (const job of jobs.values()) job.controller.abort();
      jobs.clear();
    };
  }, [chat]);

  async function run(groupId: string, files: readonly TransferFile[], fresh?: { text: string; files: readonly File[] }, id?: string) {
    if (!chat || active.current.has(groupId)) return;
    const job = { controller: new AbortController(), cancel: false, publishing: false };
    active.current.set(groupId, job);
    const current = () => active.current.get(groupId) === job;
    let draftId = id;
    function show(state: Omit<AttachmentTransfer, "draftId">) {
      if (!current()) return;
      setTransfers((previous) => new Map(previous).set(groupId, { ...state, ...(draftId ? { draftId } : {}) }));
    }
    show({ files, phase: "working", message: "Preparing encrypted upload…" });
    try {
      const options: AttachmentSendOptions = {
        signal: job.controller.signal,
        onDraft: (value) => { draftId = value; },
        onProgress: (progress) => {
          if (job.cancel) return;
          const message = progress.phase === "encrypting" ? "Encrypting attachments…"
            : progress.phase === "uploading" ? "Uploading encrypted attachments…" : "Verifying uploaded attachment…";
          show({ files, progress, phase: "working", message });
        },
        onPublishing: () => {
          job.publishing = true;
          show({ files, phase: "publishing", message: "Waiting for the message receipt…" });
        },
      };
      if (fresh) await chat.sendAttachments(groupId, fresh.text, fresh.files, options);
      else if (id) await chat.resumeAttachmentSend(id, options);
      show({ files: [], phase: "done", message: "Attachment message sent." });
    } catch (error) {
      if (!current()) return;
      if (error instanceof BrowserAuthError && error.status === 401) sessionEnded();
      try {
        if (job.cancel) {
          show({ files, phase: "cancelling", message: "Cancelling upload…" });
          if (draftId) await chat.cancelAttachmentSend(draftId);
          show({ files: [], phase: "done", message: "Attachment upload cancelled." });
        } else {
          const pending = (await chat.pendingAttachmentSends(groupId)).some((item) => item.id === draftId);
          if (!pending) draftId = undefined;
          show({
            files, phase: "failed", message: error instanceof Error ? error.message : "Could not send the attachments.",
            ...(fresh && (!pending || error instanceof AttachmentUploadUnavailable) ? { retry: fresh } : {}),
          });
        }
      } catch {
        show({ files, phase: "failed", message: job.cancel
          ? "The upload stopped, but cleanup could not be requested. Try discarding the draft again."
          : "Could not send the attachments. Check the connection and retry the draft." });
      }
    } finally {
      if (current()) {
        active.current.delete(groupId);
        refresh();
      }
    }
  }

  async function discard(groupId: string, id: string) {
    if (!chat || active.current.has(groupId)) return false;
    const job = { controller: new AbortController(), cancel: true, publishing: false };
    active.current.set(groupId, job);
    const current = () => active.current.get(groupId) === job;
    setTransfers((previous) => new Map(previous).set(groupId, {
      files: [], phase: "cancelling", message: "Discarding attachment draft…", draftId: id,
    }));
    try {
      await chat.cancelAttachmentSend(id);
      if (current()) setTransfers((previous) => new Map(previous).set(groupId, {
        files: [], phase: "done", message: "Attachment draft cleared.",
      }));
      return true;
    } catch (error) {
      if (current()) {
        if (error instanceof BrowserAuthError && error.status === 401) sessionEnded();
        setTransfers((previous) => new Map(previous).set(groupId, {
          files: [], phase: "failed", message: "Could not discard the draft. Check the connection and retry.", draftId: id,
        }));
      }
      return false;
    } finally {
      if (current()) {
        active.current.delete(groupId);
        refresh();
      }
    }
  }

  return {
    transfers,
    send: (groupId: string, text: string, files: readonly File[]) => run(groupId, files.map(({ name, size }) => ({ name, size })), { text, files }),
    resume: (groupId: string, id: string, files: readonly TransferFile[]) => run(groupId, files, undefined, id),
    discard,
    cancel(groupId: string) {
      const job = active.current.get(groupId);
      if (job && !job.publishing && !job.cancel) {
        job.cancel = true;
        setTransfers((previous) => {
          const state = previous.get(groupId);
          return state ? new Map(previous).set(groupId, { ...state, phase: "cancelling", message: "Stopping upload…" }) : previous;
        });
        job.controller.abort();
      }
    },
  };
}

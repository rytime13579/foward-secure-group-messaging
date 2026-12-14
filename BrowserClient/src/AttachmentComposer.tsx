import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import type { GroupChat } from "./chat/groupChat";
import type { useAttachmentTransfers } from "./chat/useAttachmentTransfers";
import { attachmentAccept, formatBytes, mediaLabel, selectMedia, validateSelection } from "./chat/mediaFormats";
import { useObjectUrl } from "./ReceivedMedia";

type Selected = Awaited<ReturnType<typeof selectMedia>> & { id: string };
type Drafts = Awaited<ReturnType<GroupChat["pendingAttachmentSends"]>>;

function FilePreview({ item, remove }: { item: Selected; remove: () => void }) {
  const url = useObjectUrl(item.preview ? item.file : null);
  const [failed, setFailed] = useState(false);
  return (
    <li>
      {url && !failed && <img src={url} alt={"Preview of " + item.file.name} onError={() => setFailed(true)} />}
      <div className="media-details">
        <strong>{item.file.name}</strong>
        <span>{mediaLabel(item.type)} · {formatBytes(item.file.size)}</span>
        {failed && <span>Preview unavailable in this browser.</span>}
      </div>
      <button type="button" onClick={remove} aria-label={"Remove " + item.file.name}>Remove</button>
    </li>
  );
}

export function AttachmentComposer({ chat, groupId, busy, canSend, revision, transfers, sendText }: {
  chat: GroupChat | undefined;
  groupId: string;
  busy: boolean;
  canSend: boolean;
  revision: number;
  transfers: ReturnType<typeof useAttachmentTransfers>;
  sendText: (text: string) => Promise<boolean>;
}) {
  const [files, setFiles] = useState<Selected[]>([]);
  const [caption, setCaption] = useState("");
  const [error, setError] = useState("");
  const [selecting, setSelecting] = useState(false);
  const [drafts, setDrafts] = useState<Drafts>([]);
  const input = useRef<HTMLInputElement>(null);
  const selectingJob = useRef<AbortController | undefined>(undefined);
  const transfer = transfers.transfers.get(groupId);
  const phase = transfer?.phase;
  const active = phase === "working" || phase === "publishing" || phase === "cancelling";

  useEffect(() => () => selectingJob.current?.abort(), []);
  useEffect(() => {
    if (!chat) return;
    let mounted = true;
    void chat.pendingAttachmentSends(groupId).then((pending) => {
      if (mounted) setDrafts(pending);
    }, () => {});
    return () => { mounted = false; };
  }, [chat, groupId, phase, revision]);

  async function select(incoming: readonly File[]) {
    if (!chat || !canSend || active || !incoming.length || selectingJob.current) return;
    const controller = new AbortController();
    selectingJob.current = controller;
    setSelecting(true);
    setError("");
    try {
      const verified: Selected[] = [];
      for (const file of incoming) {
        controller.signal.throwIfAborted();
        verified.push({ ...await selectMedia(file), id: crypto.randomUUID() });
      }
      controller.signal.throwIfAborted();
      const limits = await chat.attachmentLimits(groupId, controller.signal);
      controller.signal.throwIfAborted();
      validateSelection([...files.map(({ file }) => file), ...incoming], limits);
      // Preserve removals the user made while the new files were being inspected.
      setFiles((previous) => [...previous, ...verified]);
    } catch (failure) {
      if (!controller.signal.aborted) setError(failure instanceof Error ? failure.message : "Could not select these attachments.");
    } finally {
      if (!controller.signal.aborted) setSelecting(false);
      selectingJob.current = undefined;
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!chat || busy || !canSend || selecting) return;
    const text = caption.trim();
    if (files.length) {
      if (active) return;
      const selected = files.map(({ file }) => file);
      setFiles([]);
      setCaption("");
      setError("");
      void transfers.send(groupId, text, selected);
    } else if (text && await sendText(text)) {
      setCaption((current) => current.trim() === text ? "" : current);
    }
  }

  const progress = transfer?.progress;
  const amount = progress ? progress.bytes / Math.max(1, progress.totalBytes) : 0;
  const total = transfer?.files.reduce((sum, file) => sum + file.size, 0) ?? 0;
  const aggregate = !progress ? 0 : (transfer?.files.reduce((sum, file, index) =>
    sum + file.size * (index < progress.fileIndex ? 1 : index === progress.fileIndex ? amount : 0), 0) ?? 0);
  const fraction = total ? Math.min(1, aggregate / total) : Math.min(1, amount);

  return (
    <form className="composer" onSubmit={(event) => void submit(event)}
      onDragOver={(event) => {
        if (Array.from(event.dataTransfer.types).includes("Files")) event.preventDefault();
      }}
      onDrop={(event) => {
        if (!event.dataTransfer.files.length) return;
        event.preventDefault();
        void select(Array.from(event.dataTransfer.files));
      }}>
      {files.length > 0 && <ul className="composer-attachments" aria-label="Selected attachments">
        {files.map((item) => <FilePreview key={item.id} item={item}
          remove={() => setFiles((current) => current.filter(({ id }) => id !== item.id))} />)}
      </ul>}
      {error && <p className="attachment-feedback" role="alert">{error}</p>}
      {transfer && (
        <section className="attachment-feedback" aria-label="Attachment upload">
          <p role={phase === "failed" ? "alert" : "status"}>{transfer.message}</p>
          {progress && active && (
            <>
              <label>{progress.phase === "encrypting" ? "Message encryption progress" : "Message upload progress"}
                <progress max={1} value={fraction} /> {Math.round(fraction * 100)}%
              </label>
              <ul className="transfer-files">
                {transfer.files.map((file, index) => (
                  <li key={index}><label>{file.name}
                    <progress max={1} value={index < progress.fileIndex ? 1 : index === progress.fileIndex ? amount : 0} />
                  </label></li>
                ))}
              </ul>
            </>
          )}
          {phase === "working" && <button type="button" onClick={() => transfers.cancel(groupId)}>Cancel upload</button>}
          {phase === "failed" && transfer.retry && canSend && (
            <button type="button" disabled={active} onClick={() => {
              const retry = transfer.retry;
              if (!retry) return;
              void (async () => {
                if (!transfer.draftId || await transfers.discard(groupId, transfer.draftId)) {
                  await transfers.send(groupId, retry.text, retry.files);
                }
              })();
            }}>{transfer.draftId ? "Restart upload" : "Retry attachment send"}</button>
          )}
        </section>
      )}
      {drafts.filter((draft) => !(active && transfer?.draftId === draft.id)).map((draft) => (
        <section className="attachment-feedback" aria-label="Unsent attachment message" key={draft.id}>
          <p>{draft.text || draft.files.map(({ name }) => name).join(", ") || "Unsent attachments"}</p>
          {draft.ready ? <button type="button" disabled={active || !canSend}
            onClick={() => void transfers.resume(groupId, draft.id, draft.files)}>Retry upload</button>
            : <p>File preparation was interrupted. Discard this draft and select the files again.</p>}
          <button type="button" disabled={active} onClick={() => void transfers.discard(groupId, draft.id)}>Discard upload</button>
        </section>
      ))}
      <div className="composer-controls">
        <button type="button" disabled={!chat || !canSend || active || selecting} onClick={() => input.current?.click()}>
          Attach files
        </button>
        <input ref={input} type="file" aria-label="Attachment files" hidden multiple accept={attachmentAccept}
          disabled={!chat || !canSend || active || selecting}
          onChange={(event) => {
            const selected = Array.from(event.currentTarget.files ?? []);
            event.currentTarget.value = "";
            void select(selected);
          }} />
        <input aria-label="Message" name="message" placeholder="Write a message" required={!files.length}
          disabled={!chat || busy || !canSend} value={caption} onChange={(event) => setCaption(event.currentTarget.value)}
          onPaste={(event) => {
            const clipboard = event.clipboardData;
            const files = clipboard.files.length ? Array.from(clipboard.files) : Array.from(clipboard.items)
              .filter(({ kind }) => kind === "file").map((item) => item.getAsFile()).filter((item) => item !== null);
            const images = files.filter(({ type }) => type.startsWith("image/"));
            if (!images.length) return;
            event.preventDefault();
            void select(images);
          }} />
        <button className="primary" disabled={!chat || busy || !canSend || selecting || (active && files.length > 0)}>Send</button>
      </div>
    </form>
  );
}

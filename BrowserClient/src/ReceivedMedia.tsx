import { useCallback, useEffect, useRef, useState } from "react";
import type { AttachmentDescriptor } from "discord2-security-ts";
import { parseAttachmentDescriptor } from "discord2-security-ts";
import type { GroupChat } from "./chat/groupChat";
import {
  BLOB_DOWNLOAD_BYTES, IMAGE_PREVIEW_BYTES, formatBytes, imagePreviewFits, mediaFilename, mediaLabel, supportedMediaType,
} from "./chat/mediaFormats";
import type { MediaType } from "./chat/mediaFormats";
import { filePicker, readMediaBlob, saveMediaFile } from "./chat/mediaDownload";

export function useObjectUrl(blob: Blob | null): string | undefined {
  const [url, setUrl] = useState<{ blob: Blob; value: string }>();
  useEffect(() => {
    if (!blob) {
      setUrl(undefined);
      return;
    }
    const value = URL.createObjectURL(blob);
    setUrl({ blob, value });
    return () => URL.revokeObjectURL(value);
  }, [blob]);
  return url?.blob === blob ? url?.value : undefined;
}

function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  try {
    link.click();
  } finally {
    link.remove();
    // Allow the download to take ownership before revoking the temporary URL.
    window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
  }
}

function FullImage({ url, name, close }: { url: string; name: string; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => { dialog.current?.showModal(); }, []);
  return (
    <dialog ref={dialog} className="attachment-full-image" aria-label={name} onClose={close}>
      <form method="dialog"><button autoFocus>Close image</button></form>
      <img src={url} alt={name} />
    </dialog>
  );
}

type DownloadMode = "auto" | "preview" | "save";

function MediaCard({ chat, groupId, descriptor, type, autoImages }: {
  chat: Pick<GroupChat, "downloadAttachment">;
  groupId: string;
  descriptor: AttachmentDescriptor;
  type: MediaType;
  autoImages: boolean;
}) {
  const card = useRef<HTMLElement>(null);
  const player = useRef<HTMLVideoElement>(null);
  const job = useRef<{ controller: AbortController; mode: DownloadMode } | undefined>(undefined);
  const [visible, setVisible] = useState(false);
  const [preview, setPreview] = useState<{ blob: Blob; automatic: boolean }>();
  const [full, setFull] = useState(false);
  const [problem, setProblem] = useState("");
  const [status, setStatus] = useState("");
  const [progress, setProgress] = useState<{ mode: DownloadMode; bytes: number }>();
  const [previewDisabled, disablePreview] = useState(false);
  const [manualOnly, setManualOnly] = useState(false);
  const [fullOnLoad, setFullOnLoad] = useState(false);
  const url = useObjectUrl(preview?.blob ?? null);
  const isImage = descriptor.attachment_type === "image";
  const mayPreview = descriptor.plaintext_bytes <= (isImage ? IMAGE_PREVIEW_BYTES : BLOB_DOWNLOAD_BYTES);
  const nativeSave = filePicker();
  const filename = mediaFilename(descriptor.filename, type);
  const canSave = Boolean(nativeSave) || descriptor.plaintext_bytes <= BLOB_DOWNLOAD_BYTES;

  const stop = useCallback(() => {
    const active = job.current;
    job.current = undefined;
    active?.controller.abort();
  }, []);

  useEffect(() => () => stop(), [stop]);
  useEffect(() => {
    if (!autoImages || !isImage || !mayPreview || typeof IntersectionObserver === "undefined" || !card.current) return;
    const observer = new IntersectionObserver(([entry]) => setVisible(Boolean(entry?.isIntersecting)));
    observer.observe(card.current);
    return () => observer.disconnect();
  }, [autoImages, isImage, mayPreview]);

  const start = useCallback(async (mode: DownloadMode) => {
    if (job.current) return;
    const controller = new AbortController();
    const { signal } = controller;
    job.current = { controller, mode };
    setProblem("");
    setStatus("");
    setProgress({ mode, bytes: 0 });
    const read = (write: (chunk: Uint8Array) => Promise<void>, signal: AbortSignal) =>
      chat.downloadAttachment(groupId, descriptor, write, signal);
    const update = (bytes: number) => {
      if (job.current?.controller === controller) setProgress({ mode, bytes });
    };
    try {
      const picker = mode === "save" ? filePicker() : undefined;
      if (picker) {
        const handle = await picker({ suggestedName: filename });
        signal.throwIfAborted();
        await saveMediaFile(handle, read, type, descriptor.plaintext_bytes, update, signal);
        if (job.current?.controller === controller) setStatus("Attachment saved.");
      } else {
        const blob = await readMediaBlob(read, type, descriptor.plaintext_bytes, update, signal);
        if (mode === "save") {
          signal.throwIfAborted();
          saveBlob(blob, filename);
          setStatus("Attachment download started.");
        } else {
          if (isImage && !await imagePreviewFits(blob)) {
            disablePreview(true);
            throw new Error("This image cannot be previewed at a safe size. Download the original to view it.");
          }
          signal.throwIfAborted();
          setPreview({ blob, automatic: mode === "auto" });
          if (mode === "preview" && isImage) setFullOnLoad(true);
        }
      }
    } catch (error) {
      if (job.current?.controller === controller && !(error instanceof DOMException && error.name === "AbortError")) {
        setProblem(error instanceof Error ? error.message : "Could not verify or download this attachment.");
      }
    } finally {
      if (job.current?.controller === controller) {
        job.current = undefined;
        setProgress(undefined);
      }
    }
  }, [chat, descriptor, filename, groupId, isImage, type]);

  useEffect(() => {
    if (autoImages && isImage && mayPreview && visible && !manualOnly && !previewDisabled
        && !problem && !preview && !progress) void start("auto");
  }, [autoImages, isImage, mayPreview, visible, manualOnly, previewDisabled, problem, preview, progress, start]);

  useEffect(() => {
    if (visible || full || !autoImages) return;
    if (job.current?.mode === "auto") {
      stop();
      setProgress(undefined);
    }
    if (preview?.automatic) setPreview(undefined);
  }, [visible, full, autoImages, preview, stop]);

  function decodeFailed() {
    setPreview(undefined);
    disablePreview(true);
    setFull(false);
    setProblem(isImage ? "This browser could not decode the image. You can download the original."
      : "This browser could not play this video codec. You can download the original.");
  }

  return (
    <section ref={card} className="received-media" aria-label={descriptor.filename}>
      <div className="media-details">
        <strong>{descriptor.filename}</strong>
        <span>{mediaLabel(type)} · {formatBytes(descriptor.plaintext_bytes)}</span>
      </div>
      {url && isImage && (
        <img className="received-image" src={url} alt={descriptor.filename} onError={decodeFailed}
          onLoad={() => {
            if (fullOnLoad) {
              setFullOnLoad(false);
              setFull(true);
            }
          }} />
      )}
      {url && !isImage && (
        <video ref={player} className="received-video" src={url} aria-label={descriptor.filename}
          controls playsInline preload="metadata" onError={decodeFailed} />
      )}
      {full && url && <FullImage url={url} name={descriptor.filename} close={() => setFull(false)} />}
      {!mayPreview && <p>{isImage ? "Download this image to view it at full size."
        : "This video is too large for in-chat playback. Save it to a file and open it locally."}</p>}
      {!canSave && <p>Saving this file requires a browser with Save to file support, such as desktop Chromium.</p>}
      {problem && <p role="alert">{problem}</p>}
      {status && <p role="status">{status}</p>}
      {progress && (
        <div className="media-progress">
          <label>Downloading and verifying
            <progress max={descriptor.plaintext_bytes} value={progress.bytes} />
          </label>
          <button type="button" onClick={() => {
            stop();
            setManualOnly(true);
            setProgress(undefined);
            setStatus("Download cancelled.");
          }}>Cancel download</button>
        </div>
      )}
      <div className="media-actions">
        {mayPreview && !previewDisabled && (isImage || !preview) && (
          <button type="button" disabled={Boolean(progress)} onClick={() => {
            setManualOnly(true);
            if (url && isImage) setFull(true);
            else void start("preview");
          }}>{isImage ? "View full image" : "Load video"}</button>
        )}
        {url && !isImage && (
          <>
            {document.fullscreenEnabled && <button type="button" onClick={() => {
              void player.current?.requestFullscreen().catch(() => setProblem("Fullscreen is unavailable in this browser."));
            }}>Fullscreen</button>}
            <button type="button" onClick={() => setPreview(undefined)}>Close video</button>
          </>
        )}
        <button type="button" disabled={Boolean(progress) || !canSave} onClick={() => {
          setManualOnly(true);
          if (preview && !nativeSave) saveBlob(preview.blob, filename);
          else void start("save");
        }}>{nativeSave && descriptor.plaintext_bytes > BLOB_DOWNLOAD_BYTES ? "Save to file" : "Download original"}</button>
      </div>
    </section>
  );
}

export function ReceivedMedia({ chat, groupId, value, autoImages = true }: {
  chat: Pick<GroupChat, "downloadAttachment">;
  groupId: string;
  value: unknown;
  autoImages?: boolean;
}) {
  let descriptor: AttachmentDescriptor;
  try {
    descriptor = parseAttachmentDescriptor(value);
    if (descriptor.group_id !== groupId || !supportedMediaType(descriptor.mime_type)
        || !descriptor.mime_type.startsWith(descriptor.attachment_type + "/")) throw new Error();
  } catch {
    return <p>Unsupported attachment format.</p>;
  }
  return <MediaCard key={descriptor.storage_id} chat={chat} groupId={groupId}
    descriptor={descriptor} type={descriptor.mime_type as MediaType} autoImages={autoImages} />;
}

type VoiceIconName = "phone" | "ring" | "leave" | "mic" | "muted" | "speaking" | "people" | "time";

export function VoiceIcon({ name }: { name: VoiceIconName }) {
  return (
    <svg className={"voice-icon voice-icon-" + name} aria-hidden="true" viewBox="0 0 24 24" width="18" height="18"
      fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
      {(name === "phone" || name === "ring" || name === "leave") &&
        <path d="M6.6 3H4.7A1.8 1.8 0 0 0 3 5C3.9 13.4 10.6 20.1 19 21a1.8 1.8 0 0 0 2-1.7v-2.1a1.8 1.8 0 0 0-1.3-1.8l-3.4-1a1.8 1.8 0 0 0-1.8.5l-1.4 1.4a15.1 15.1 0 0 1-5.4-5.4l1.4-1.4a1.8 1.8 0 0 0 .5-1.8l-1-3.4A1.9 1.9 0 0 0 6.6 3Z" />}
      {name === "ring" && <path d="M14 3a8 8 0 0 1 7 7M14 7a4 4 0 0 1 3 3" />}
      {name === "mic" && <path d="M9 5a3 3 0 0 1 6 0v6a3 3 0 0 1-6 0ZM5 11a7 7 0 0 0 14 0M12 18v4m-3 0h6" />}
      {name === "muted" && <path d="M3 3l18 18M9 9v2a3 3 0 0 0 4.5 2.6M15 9V5a3 3 0 0 0-5.5-1.6M5 11a7 7 0 0 0 12 5M19 11l-.2 1M12 18v4m-3 0h6" />}
      {name === "speaking" && <path d="M3 10v4m4-8v12m5-15v18m5-14v10m4-7v4" />}
      {name === "people" && <path d="M2 20v-1a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v1M9 11a4 4 0 1 0 0-8 4 4 0 1 0 0 8Zm8-7a4 4 0 0 1 0 7m2 4a5 5 0 0 1 3 5" />}
      {name === "time" && <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></>}
    </svg>
  );
}

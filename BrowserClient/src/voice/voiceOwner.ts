// Hold a Web Lock for the lifetime of the elected workspace. Waiting tabs
// continue to receive ordinary chat hints, never bind or ask for capture.
export function electVoiceOwner(deviceId: string, notify: (owner: boolean) => void) {
  const controller = new AbortController();
  const { signal } = controller;
  const name = "group-chat-voice:" + deviceId;
  const hold = async () => {
    if (signal.aborted) return;
    notify(true);
    await new Promise<void>((resolve) => signal.addEventListener("abort", () => resolve(), { once: true }));
  };
  async function elect() {
    const won = await navigator.locks.request(name, { ifAvailable: true }, async (lock) => {
      if (lock) await hold();
      return Boolean(lock);
    });
    if (!won && !signal.aborted) {
      notify(false);
      await navigator.locks.request(name, { signal }, hold);
    }
  }
  void elect().catch(() => { if (!signal.aborted) notify(false); });
  return () => controller.abort();
}

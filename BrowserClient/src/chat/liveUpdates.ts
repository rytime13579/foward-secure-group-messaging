import { BrowserAuthError, getSession, listDevices } from "./browserAuth";

const initialDelay = 250;
const maxDelay = 5_000;
const idleTimeout = 40_000;
const protocol = "voice.v1";

export interface LiveVoice {
  connected(write: (message: string, queueLimit: number) => boolean, reset: () => void): void;
  disconnected(): void;
  message(body: string): void;
  sync(heartbeat: boolean): void;
  networkChanged(): void;
}

export function connectLiveUpdates(
  deviceId: string, sync: () => void, sessionEnded: () => void, refreshPresence: () => void, voice?: LiveVoice,
): () => void {
  let stopped = false;
  let checking = false;
  let socket: WebSocket | undefined;
  let retryTimer: number | undefined;
  let idleTimer: number | undefined;
  let drainTimer: number | undefined;
  let delay = initialDelay;
  let retryVoiceAt = 0;
  let failures = 0;
  let approved = false;

  function scheduleReconnect() {
    if (stopped || retryTimer !== undefined || !navigator.onLine) return;
    retryTimer = window.setTimeout(() => {
      retryTimer = undefined;
      void reconnect();
    }, delay * (0.75 + Math.random() * 0.5));
    delay = Math.min(delay * 2, maxDelay);
  }

  async function checkApproval() {
    if (!voice || Date.now() < retryVoiceAt) return false;
    try {
      const devices = await listDevices(AbortSignal.timeout(5000));
      return devices.some((d) => d.device_id === deviceId && d.group_approved && !d.revoked);
    } catch (error) {
      if (error instanceof BrowserAuthError && error.status === 401) throw error;
      return false;
    }
  }

  async function reconnect(initial = false) {
    if (stopped || checking || socket || !navigator.onLine) return;
    checking = true;
    try {
      if (!initial && (await getSession(AbortSignal.timeout(5000))).device_id !== deviceId) {
        if (!stopped) sessionEnded();
        return;
      }
      approved = await checkApproval();
      if (!stopped) connect(approved);
    } catch (error) {
      if (stopped) return;
      if (error instanceof BrowserAuthError && error.status === 401) sessionEnded();
      else scheduleReconnect();
    } finally {
      checking = false;
    }
  }

  async function upgrade(connection: WebSocket) {
    if (!voice || checking || approved || Date.now() < retryVoiceAt) return;
    checking = true;
    try {
      const eligible = await checkApproval();
      if (!stopped && eligible && socket === connection) connection.close();
    } catch (error) {
      if (!stopped && error instanceof BrowserAuthError && error.status === 401) sessionEnded();
    } finally {
      checking = false;
    }
  }

  function connect(optIn: boolean) {
    const url = new URL("/api/browser/live", window.location.origin);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    const connection = optIn ? new WebSocket(url, protocol) : new WebSocket(url);
    socket = connection;
    let ready = false;
    let closing = false;
    let sent = 0;
    function interrupt() {
      if (closing || stopped || socket !== connection) return;
      closing = true;
      // A closing handshake can take several seconds. Suspend media now.
      if (ready) voice?.disconnected();
      connection.close();
    }
    function waitForServer() {
      window.clearTimeout(idleTimer);
      idleTimer = window.setTimeout(interrupt, idleTimeout);
    }
    function write(message: string, queueLimit: number) {
      if (stopped || closing || socket !== connection || !ready || connection.readyState !== WebSocket.OPEN) return false;
      if (!connection.bufferedAmount) {
        sent = 0;
        window.clearTimeout(drainTimer);
        drainTimer = undefined;
      }
      if (++sent > Math.min(queueLimit, 64) || connection.bufferedAmount + new TextEncoder().encode(message).length > 512 * 1024) {
        interrupt();
        return false;
      }
      connection.send(message);
      drainTimer ??= window.setTimeout(() => {
        drainTimer = undefined;
        if (connection.bufferedAmount) interrupt();
      }, 10_000);
      return true;
    }
    waitForServer();
    connection.onmessage = ({ data }: MessageEvent<unknown>) => {
      if (closing || connection.readyState !== WebSocket.OPEN) return;
      waitForServer();
      if (data === "sync") {
        delay = initialDelay;
        if (optIn && connection.protocol === protocol && !ready) {
          ready = true;
          failures = 0;
          voice?.connected(write, interrupt);
        } else if (ready) voice?.sync(false);
        else if (!optIn) void upgrade(connection);
        sync();
      } else if (data === "heartbeat") {
        if (ready) voice?.sync(true);
        else if (!optIn) void upgrade(connection);
        refreshPresence();
      } else if (ready && typeof data === "string") voice?.message(data);
    };
    connection.onclose = () => {
      window.clearTimeout(idleTimer);
      window.clearTimeout(drainTimer);
      drainTimer = undefined;
      socket = undefined;
      if (ready && !closing) voice?.disconnected();
      // Voice admission can be unavailable or over quota. Keep ordinary chat
      // and presence working and try the upgrade again on a later heartbeat.
      if (optIn && !ready && ++failures >= 3) {
        failures = 0;
        retryVoiceAt = Date.now() + 60_000;
      }
      scheduleReconnect();
    };
  }

  function online() {
    if (socket?.readyState === WebSocket.OPEN) {
      sync();
      voice?.networkChanged();
    } else {
      window.clearTimeout(retryTimer);
      retryTimer = undefined;
      void reconnect();
    }
  }

  function offline() {
    voice?.disconnected();
    socket?.close();
  }

  void reconnect(true);
  window.addEventListener("online", online);
  window.addEventListener("offline", offline);
  return () => {
    stopped = true;
    window.clearTimeout(retryTimer);
    window.clearTimeout(idleTimer);
    window.clearTimeout(drainTimer);
    window.removeEventListener("online", online);
    window.removeEventListener("offline", offline);
    if (socket) {
      socket.onmessage = null;
      socket.onclose = null;
      socket.close();
    }
    voice?.disconnected();
  };
}

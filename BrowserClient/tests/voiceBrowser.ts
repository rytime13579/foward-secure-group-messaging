import { expect, test as base } from "@playwright/test";
import type { Page } from "@playwright/test";
import { authenticate, inviteAccount, openPage } from "./authHelpers";

declare global {
  interface Window {
    voiceProbe: {
      pcs: RTCPeerConnection[];
      microphones: MediaStreamTrack[];
      sockets: WebSocket[];
      contexts: AudioContext[];
      elements: Set<HTMLMediaElement>;
      tones: number;
      attempts: number;
      restarts: number;
      configurations: number;
      iceErrors: number;
      directCandidates: number;
      established: number;
      offers: number;
      sequences: number[];
      descriptions: number;
      candidates: number;
      blockPlayback: boolean;
      blockRingtone: boolean;
      denyCapture: boolean;
      delayCapture: boolean;
      grantCapture?: () => void;
      holdBind: boolean;
      heldBind?: () => void;
      holdSignals: boolean;
      flushSignals?: () => void;
    };
  }
}

// Instrument the native browser. No peer, ICE agent, RTP stream, server
// signaling, or audio track is replaced with a test implementation.
export function observeVoice() {
  const probe: Window["voiceProbe"] = {
    pcs: [], microphones: [], sockets: [], contexts: [], elements: new Set(), tones: 0, attempts: 0, restarts: 0,
    configurations: 0, iceErrors: 0, directCandidates: 0, established: 0, offers: 0, sequences: [], descriptions: 0, candidates: 0,
    blockPlayback: false, blockRingtone: false, denyCapture: false, delayCapture: false, holdBind: false, holdSignals: false,
  };
  window.voiceProbe = probe;
  const capture = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  navigator.mediaDevices.getUserMedia = async (constraints) => {
    probe.attempts++;
    if (probe.denyCapture) throw new DOMException("Denied by test", "NotAllowedError");
    if (!constraints?.audio || constraints.video) throw new Error("Expected audio-only capture");
    if (probe.delayCapture) await new Promise<void>((resolve) => {
      probe.grantCapture = () => {
        probe.delayCapture = false;
        delete probe.grantCapture;
        resolve();
      };
    });
    const stream = await capture({ video: false, audio: {
      echoCancellation: false, autoGainControl: false, noiseSuppression: false,
    } });
    probe.microphones.push(...stream.getTracks());
    return stream;
  };
  const play = HTMLMediaElement.prototype.play;
  HTMLMediaElement.prototype.play = function () {
    if (this.srcObject instanceof MediaStream) {
      probe.elements.add(this);
      if (probe.blockPlayback) return Promise.reject(new DOMException("Test autoplay restriction", "NotAllowedError"));
    }
    return play.call(this);
  };
  window.AudioContext = class extends AudioContext {
    override get state() { return probe.blockRingtone ? "suspended" : super.state; }
    override resume() {
      if (probe.blockRingtone) return Promise.reject(new DOMException("Test autoplay restriction", "NotAllowedError"));
      return super.resume();
    }
    constructor(options?: AudioContextOptions) {
      super(options);
      probe.contexts.push(this);
    }
    override createOscillator() { probe.tones++; return super.createOscillator(); }
  };
  window.WebSocket = class extends WebSocket {
    private delayed: string[] = [];
    constructor(url: string | URL, protocols?: string | string[]) {
      super(url, protocols);
      probe.sockets.push(this);
      this.addEventListener("message", (event) => {
        if (!probe.holdBind || !event.data.startsWith("{") || JSON.parse(event.data).type !== "voice.bound") return;
        event.stopImmediatePropagation();
        probe.heldBind = () => {
          probe.holdBind = false;
          delete probe.heldBind;
          this.dispatchEvent(new MessageEvent("message", { data: event.data }));
        };
      });
    }
    override send(data: Parameters<WebSocket["send"]>[0]) {
      if (typeof data === "string") {
        const { signal } = JSON.parse(data);
        if (signal) {
          probe.sequences.push(signal.sequence);
          if (signal.type === "voice.signal.offer") probe.offers++;
          if (probe.holdSignals) {
            if (this.delayed.length >= 64) throw new Error("Unexpected signaling volume");
            this.delayed.push(data);
            probe.flushSignals = () => {
              probe.holdSignals = false;
              delete probe.flushSignals;
              for (const frame of this.delayed.splice(0)) super.send(frame);
            };
            return;
          }
        }
      }
      super.send(data);
    }
  };
  window.RTCPeerConnection = class extends RTCPeerConnection {
    constructor(config?: RTCConfiguration) {
      super(config);
      probe.pcs.push(this);
      this.addEventListener("icecandidateerror", () => probe.iceErrors++);
      this.addEventListener("icecandidate", ({ candidate }) => {
        if (candidate?.candidate && candidate.type !== "relay") probe.directCandidates++;
      });
      this.addEventListener("connectionstatechange", () => {
        if (this.connectionState === "connected") probe.established++;
      });
    }
    override restartIce() { probe.restarts++; super.restartIce(); }
    override setConfiguration(config?: RTCConfiguration) {
      probe.configurations++;
      super.setConfiguration(config);
    }
  };
  const description = RTCPeerConnection.prototype.setRemoteDescription;
  const candidate = RTCPeerConnection.prototype.addIceCandidate;
  RTCPeerConnection.prototype.setRemoteDescription = new Proxy(description, {
    apply(target, self, args) { probe.descriptions++; return Reflect.apply(target, self, args); },
  });
  RTCPeerConnection.prototype.addIceCandidate = new Proxy(candidate, {
    apply(target, self, args) { probe.candidates++; return Reflect.apply(target, self, args); },
  });
}

export const test = base.extend<{ user: (name: string) => Promise<Page> }>({
  user: async ({ browser, baseURL }, use) => {
    if (!baseURL || !process.env.BROWSER_CLIENT_TEST_MICROPHONE) throw new Error("Run the isolated voice suite.");
    const pages: Page[] = [];
    const errors: string[] = [];
    try {
      await use(async (name: string) => {
        const context = await browser.newContext({ baseURL, permissions: ["microphone"], viewport: { width: 1440, height: 900 } });
        await context.addInitScript(observeVoice);
        const page = await context.newPage();
        pages.push(page);
        page.on("pageerror", (error) => errors.push(error.name));
        await authenticate(page, name, true);
        return page;
      });
      expect(errors).toEqual([]);
    } finally {
      await Promise.all(pages.map((page) => page.context().close()));
    }
  },
});

export function button(page: Page, name: string) {
  return page.getByRole("button", { name, exact: true });
}

export const panel = (page: Page) => page.getByRole("region", { name: "Voice call", exact: true });
export const incoming = (page: Page) => page.getByRole("region", { name: "Incoming group call" });
export const header = (page: Page) => page.locator(".workspace-header");

export async function start(page: Page) {
  await button(page, "Call").click();
  await expect(button(page, "In call")).toBeVisible({ timeout: 10_000 });
  await expect(panel(page)).toBeVisible();
}

export async function addMember(owner: Page, member: Page) {
  await inviteAccount(owner, member);
  await openPage(member, "Inbox");
  await button(member, "Accept invitation").click();
  await expect(member.getByText("Epoch 2", { exact: true })).toBeVisible({ timeout: 12_000 });
  await expect(owner.getByText("Epoch 2", { exact: true })).toBeVisible();
}

export function resources(page: Page) {
  return page.evaluate(() => {
    const p = window.voiceProbe;
    return {
      mics: p.microphones.filter((m) => m.readyState === "live").length,
      peers: p.pcs.filter((pc) => pc.signalingState !== "closed").length,
      contexts: p.contexts.filter((context) => context.state !== "closed").length,
      players: [...p.elements].filter((e) => e.srcObject).length,
    };
  });
}

export async function released(page: Page) {
  await expect.poll(() => resources(page)).toEqual({ mics: 0, peers: 0, contexts: 0, players: 0 });
}

export function audioStats(page: Page) {
  return page.evaluate(async () => {
    const peers = window.voiceProbe.pcs.filter((pc) => pc.signalingState !== "closed");
    return Promise.all(peers.map(async (pc) => {
      const stats = await pc.getStats();
      let incoming = 0;
      let outgoing = 0;
      let energy = 0;
      let relay = false;
      for (const report of stats.values()) {
        if (report.type === "inbound-rtp" && report.kind === "audio") {
          incoming = report.packetsReceived;
          energy = report.totalAudioEnergy;
        }
        if (report.type === "outbound-rtp" && report.kind === "audio") outgoing = report.packetsSent;
        if (report.type === "transport") {
          const pair = stats.get(report.selectedCandidatePairId);
          relay = pair?.state === "succeeded" && stats.get(pair.localCandidateId)?.candidateType === "relay"
            && stats.get(pair.remoteCandidateId)?.candidateType === "relay";
        }
      }
      return { incoming, outgoing, energy, relay, policy: pc.getConfiguration().iceTransportPolicy,
        remote: pc.getReceivers().some(({ track }) => track.kind === "audio" && track.readyState === "live" && !track.muted) };
    }));
  });
}

export async function connected(page: Page, peers = 1, relay = false) {
  await expect.poll(async () => (await audioStats(page)).filter((s) => s.remote && s.incoming >= 12 && s.outgoing >= 12
    && s.energy > 0 && (!relay || (s.relay && s.policy === "relay"))).length, { timeout: 16_000 }).toBe(peers);
  await expect.poll(() => resources(page)).toMatchObject({ mics: 1, peers, players: peers });
}

export async function dropSocket(page: Page) {
  await page.evaluate(() => window.voiceProbe.sockets.find((s) => s.readyState === WebSocket.OPEN)?.close());
}

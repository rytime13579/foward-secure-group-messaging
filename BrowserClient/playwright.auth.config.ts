import { defineConfig } from "@playwright/test";
import scaffold from "./playwright.config";

const baseURL = process.env.BROWSER_CLIENT_AUTH_URL;
const certificateKey = process.env.BROWSER_CLIENT_TEST_CERT_KEY;
const microphone = process.env.BROWSER_CLIENT_TEST_MICROPHONE;
if (!baseURL || !certificateKey) throw new Error("Run the browser auth suite with the HTTPS Compose test runner.");

export default defineConfig(scaffold, {
  testMatch: microphone ? "**/voice.integration.ts" : "**/auth.integration.ts",
  ...(microphone ? { outputDir: "test-results/voice", workers: 1 } : {}),
  use: {
    ...scaffold.use,
    baseURL,
    // Voice traces would contain ephemeral credentials and SDP.
    trace: microphone ? "off" : "retain-on-failure",
    launchOptions: {
      ...scaffold.use?.launchOptions,
      // Exercise HTTPS and WebSocket upgrades over the same loopback TCP transport.
      args: ["--disable-quic", "--disable-http2", "--ignore-certificate-errors-spki-list=" + certificateKey,
        ...(microphone ? ["--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream",
          "--use-file-for-fake-audio-capture=" + microphone] : [])],
    },
  },
});

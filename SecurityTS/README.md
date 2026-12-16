# TypeScript Security API

Import the public façades and types from `discord2-security-ts`. The package is private to the repository and exposes a TypeScript entry point. Use a bundler that handles TypeScript source when importing it into a browser application.

The [voice signaling contract](../docs/voice-frontend.md#signed-signaling) uses the exported `VoiceContext` and `VoiceSignal` types, `voiceConnectionId`, `voiceSigningBytes`, `ClientSecurity.signVoiceSignal` and `verifyVoiceSignal`. Verify against a pinned `TrustedIdentity`, the expected peer context and the last accepted sequence for that generation.

```ts
import { ClientSecurity, ServerSecurity } from "discord2-security-ts";
import type { TrustedIdentity } from "discord2-security-ts";

const encoder = new TextEncoder();
const alice = new ClientSecurity("alice", "Alice", crypto.getRandomValues(new Uint8Array(32)));
const bob = new ClientSecurity("bob", "Bob", crypto.getRandomValues(new Uint8Array(32)));
const aliceIdentity: TrustedIdentity = {
  credential: encoder.encode("alice"),
  signingPublicKey: alice.signingPublicKey,
};
const bobIdentity: TrustedIdentity = {
  credential: encoder.encode("bob"),
  signingPublicKey: bob.signingPublicKey,
};

const [offer] = bob.generateKeyPackages();
if (!offer || !ServerSecurity.verifyKeyPackage(offer.publicPackage, "bob", bobIdentity.signingPublicKey)) {
  throw new Error("Bob's key package failed verification.");
}

const founder = alice.createGroup("example-group", "Example");
const added = await alice.addMember(founder, offer.publicPackage, bobIdentity);
const joined = await bob.joinGroup(added.welcome, offer.privatePackage, aliceIdentity);
const sent = alice.encryptMessage(added.state, "Hello");
const received = bob.decryptMessage(joined, sent.envelope);
```

The example generates new device keys. Applications should load the enrolled device's signing seed and pin peer signing keys from their trusted identity source. Persist the states returned with a sent or received message. Membership operations that use HPKE are asynchronous. To apply a remote Commit, await `processCommit`, then pass its handle to `mergeCommit` with the current group state.

New groups use the authenticated `equal-member` policy. Any active device can
add a device, remove a different device, or rotate after seven messages.
Removal leaves the target's slot vacant and excludes it from subsequent epoch
keys. Persist `state.policy` when saving a managed state. Existing groups
retain their legacy policy and transcript format.

Supply the trusted identity of the device that signed the Add to `joinGroup`.
An application can also supply the expected group ID, epoch, and leaf indices.
`verifyRemoval` authenticates the signed Remove addressed to the local leaf.

## Tests and type checking

Run these commands from `SecurityTS/` with Node.js 22.18 or newer.

```sh
npm ci
npm test
npm run test:interop
npx tsc --noEmit --pretty false
npm run typecheck:browser
```

The interoperability test also needs the repository's Python test dependencies. It runs `python` from the path by default. Set `SECURITY_INTEROP_PYTHON` to choose a virtual environment's interpreter. The browser type check covers the public entry point, its implementation, and the browser smoke fixture using DOM types without ambient Node types.

## Browser smoke check

Bundle the fixture for a browser. Replace `/path/to/temp` with a disposable directory.

```sh
npx --yes --package=esbuild@0.25.12 esbuild tests/browserSmoke.ts --bundle --platform=browser --target=es2022 --format=esm --outfile=/path/to/temp/browser.js
```

Create `index.html` in that directory.

```html
<!doctype html>
<body>Running browser smoke check
<script type="module">
  try {
    const { runBrowserSmoke } = await import("./browser.js");
    await runBrowserSmoke();
    document.body.textContent = "PASS";
  } catch (error) {
    document.body.textContent = String(error);
  }
</script>
</body>
```

Serve the directory with `python -m http.server 8765 --bind 127.0.0.1 --directory /path/to/temp` and open `http://127.0.0.1:8765/` to run the fixture with browser Web Crypto. It exercises Blob and File attachment encryption, key-package verification, the epoch-zero codec, Welcome processing, a staged Add Commit, and encrypted messages in both directions. The BrowserClient Playwright suite also runs this fixture.

## Attachments

Use `encryptAttachmentBlob` for Blob or File input or `encryptAttachmentChunks` for a synchronous or asynchronous iterable of plaintext chunks. Both wait for the numbered sink before reading the next chunk. Recipients can open an authenticated part with `decryptAttachmentChunk` or verify the complete ciphertext with `decryptAttachmentBlob` or `decryptAttachmentParts`. Keep decrypted output only after verification succeeds. The [attachment format](../SecurityPY/ATTACHMENT_FORMAT.md) describes the encrypted descriptor, cancellation, and upload sequence.

See the [security module parity matrix](../docs/security-module-parity.md) for public API mappings, shared formats and cross-language coverage.

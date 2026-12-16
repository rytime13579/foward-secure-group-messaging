# BrowserClient

The browser client supports password accounts, device enrollment, encrypted group chat and group voice calls. It keeps signing keys, private group state, pending sends, and personal message history in IndexedDB. Chat and voice signaling use the public SecurityTS API.

## Run the browser client

Start the [HTTPS Compose stack](../README.md#start-the-https-stack) and open its public origin. For loopback, trust the local CA as described in the root setup instructions. Browser sessions use a host-only Secure cookie and expire after seven days by default. Set `SERVER_BROWSER_SESSION_SECONDS` on FastAPI to choose a shorter lifetime.

For frontend development, install locked dependencies with `npm ci` and use `npm run dev` from this directory. Set `BROWSER_CLIENT_API_URL` to a separately started development FastAPI server. The Vite proxy forwards the API and both WebSockets. Configure FastAPI's browser origin as `http://127.0.0.1:5173` for this loopback workflow.

The browser that completes registration becomes the account's root device. For an existing account, open **Settings → Manage devices** on an approved browser and select **Set this browser as root device**. Previously enrolled browsers can keep signing in. A new browser must wait until the account has an active root device. Revoking the root device blocks sign-ins from new browsers.

On the root browser, set up automatic history transfer in **Settings**. If the account has a backup, unlock it with the history passphrase. The root browser protects the resulting credential with a non-extractable browser key in IndexedDB so it can use the credential after restarting. If you enable history later on an account that had no backup, unlock the new backup on the root browser before the next approval.

When signing in from a new browser profile, enter its six-digit code on the root browser and choose **Approve sign-in**. This authorizes group enrollment and transfer of the encrypted personal history backup. The new browser starts both automatically. An eligible group member completes each join, and the group displays **Joining…** until the browser verifies and applies its Welcome. History sync has its own status and reports when there is no backup. You can deny a request from the root browser or cancel it on the requesting browser. Requests and unreceived history transfers expire within five minutes.

Signing out clears the session and preserves the local device key for the next sign-in. Revocation blocks the device's sessions and releases its archive retention obligations. In a new group, any remaining active device can publish a signed Remove Commit for the revoked device during sync, including when the revoked device created the group.

Create a group, choose an account, and select **Invite account**. An enrolled browser on that account can accept the invitation. Acceptance binds the invitation to that browser and its signed key package. The inviting device can then sync and select **Enroll device**. The accepting browser verifies the Welcome against the inviting device's signing key.

New groups use the equal-member policy. Any active device can add another device or remove a different device. Each active member can change who receives future messages. Removing a device leaves its old leaf slot vacant and excludes it from subsequent epoch keys. Removing every device on an account requires separate device removals. A last remaining device cannot close the group through removal. Existing groups keep their original policy and device-addressed invitation flow.

After the seventh accepted message, the epoch closes to new sends. Each browser verifies its current group state and saves all seven messages before it can request a rotation turn. The device with the longest continuous authenticated WebSocket presence gets the first turn, with ties ordered by device ID. If it disconnects or its three-second turn expires, another ready browser can continue. When everyone has been offline, the first returning eligible browser can catch up and rotate. The next message uses the new epoch.

## People

Search for a username in **Discover users** and choose **Send request**. The recipient can accept or decline in **Inbox** from any browser signed in to that account. An accepted request appears in both accounts' **Friends** lists. Friends appear online while at least one enrolled browser has a live connection. Use **All friends**, **Online**, and **Offline** to filter the list.

**Devices** shows the browser and operating system when available, with **Current device** beside the browser you're using. Add or edit a label to distinguish similar browsers. Clear the input and save to remove a label. Existing device IDs remain available for group invitations and device management.

Use **Invite to group** on a friend to choose an eligible equal-member group. The **Inbox** shows incoming friend requests and group invitations, plus the status of sent items. After a friend accepts an invitation, the inviting device selects **Enroll device** from the sent invitation. Enrollment delivers the Welcome to the browser that accepted. The People view refreshes on authenticated live updates and reconnect. Legacy groups still accept device IDs through the group form. See the [People API contract](../Server/README.md#people-api).

## Voice calls

Start the [voice-enabled HTTPS stack](../README.md#group-voice-calls). Open the group on an approved device that has applied its Welcome. **Call** starts a call and **Join call** enters an existing one. When multiple slots are enabled, choose a numbered call or **Start another call**. Allow microphone access when prompted. Only the tab that owns voice for this device can capture or answer.

An incoming card follows you through groups, Friends, Inbox and Settings. Choose **Accept** to join and open the group. **Decline** stops this invitation on your device and leaves the call available to join later. Use **Enable call sounds** if the browser blocks the synthesized chime, or **Enable audio** if it blocks playback in a call. A notification never turns on the microphone.

**Mute** silences your outgoing track. **Unmute** restores it. **Speaking** reflects observed audio, and multiple callers can speak at once. The compact controls let you return, mute or leave from other pages. Navigating within the app keeps the microphone active. **Leave call**, signing out or closing the tab stops it. The last departure ends the call.

Use **Settings → Manage devices → Relay only** before joining to avoid exposing your address directly to other participants. This preference is saved per device. Calls in this mode require a working relay. The default allows direct ICE and TURN fallback. See [browser support, screenshots, protocol and testing](../docs/voice-frontend.md) and [relay configuration](../docs/voice.md).

## Group delivery

On reconnect, the browser drains each missed epoch before applying its closing Commit. It saves the updated ratchets and history before acknowledging the transition. A closed batch remains available until every eligible device has acknowledged it or been explicitly revoked. Signing out, closing the browser, and session expiration preserve that obligation. The browser keeps its personal history in IndexedDB after the server prunes the batch.

While connected, the browser receives WebSocket hints after PostgreSQL commits group or personal-history changes. The hints trigger the same HTTP reconciliation used on reconnect and by **Sync chat**. Group envelopes, membership events, and acknowledgments travel through the durable HTTP endpoints.

If the server rejects a pending send because its epoch closed, sync to the next epoch and use **Recover send** beside that message. The browser saves the replacement before retrying upload and shows one confirmed message after recovery.

In PowerShell environments that block script execution, use `npm.cmd` and `npx.cmd` for the commands below.

BrowserClient consumes the public `discord2-security-ts` package as a local dependency. Run `npm ci` in this directory again after changing the sibling SecurityTS package to refresh the installed copy.

## Verify

From `BrowserClient/`, run:

```sh
npx playwright install chromium
npx tsc --noEmit --pretty false
npm test
```

On systems that already have Chromium or Edge installed, set `BROWSER_CLIENT_CHROMIUM_PATH` to its executable path to use it for the test run. `npm test` builds the production bundle and serves it on a dynamically assigned loopback port for the Playwright smoke tests. Run `python run_all_tests.py` from the repository root for all Python, PostgreSQL, TypeScript, browser, and interoperability checks. The runner also starts the production HTTPS Compose stack with a disposable PostgreSQL database to test browser authentication, live delivery, offline catch-up, retention, and history recovery.

The browser tests include voice authentication, media profile validation, queue limits and responsive layouts. Run `python -m BrowserClient.tests.serve_voice` from the repository root for the separate HTTPS tests with real WebRTC audio, multi-party calls and relay-only ICE. No microphone hardware or production credentials are needed.

See the [desktop recovery guide](CUTOVER.md) for accessing data saved by the old desktop app.

## Personal history

Open **Personal history** and enter a separate, strong history passphrase. The
first unlock creates an encrypted key backup. Use the same passphrase for
an explicit restore on an enrolled browser. A browser that restored history
through sign-in approval can resume history sync after reload using its
locally protected credential.

The browser keeps a pending personal copy with each confirmed local message
and encrypts it before uploading. Messages collected while history is locked
are queued for the next unlock. PostgreSQL stores the encrypted copies
independently of their group delivery batches.

**Rotate history key** updates the encrypted backup before the browser uses
the new key. The backup retains older keys for earlier messages. An unlocked
browser reads the latest backup as it syncs. Keep the history passphrase
available for new browsers because the server only stores encrypted history
and cannot recover the passphrase.

An unlocked browser can show a recovery secret for you to save privately.
Enter it under **Restore with recovery secret** in a newly signed-in browser,
even when the original browser is offline. The recovery secret can unlock the
backup on its own. Existing history passphrases still work with the same
backups, and key rotation keeps every saved key version available.

For browser-to-browser restore, choose **Request history pairing** in the new
browser. Copy the displayed code into an already unlocked browser signed in
to the same account. Verify the code and explicitly approve it there. The
code binds the request to the new browser's temporary public key, and the
approving browser encrypts the unlock material to that key. The relay expires
within two minutes or when the requesting session reaches its original
expiration, and each request can deliver once. A restored browser still
needs its own group invitations and Welcomes for future live group messages.

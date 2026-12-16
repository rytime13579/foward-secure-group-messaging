# Browser group calls and voice v1

The React workspace supports audio-only WebRTC calls. [Start the voice-enabled HTTPS stack](../README.md#group-voice-calls) with an independent TURN secret. Use separate browser profiles for different accounts. See [server and relay operations](voice.md) for deployment, privacy, resource limits and [troubleshooting](voice.md#troubleshooting).

## Calling from a group

1. Wait until the device has an approved, verified place in the group. Choose **Call** beside **Sync chat** and allow microphone access. **Connecting...** covers capture, admission, socket binding and initial setup. **In call** means the local device has joined. Each remote tile reports its own audio state.
2. Other eligible signed-in devices see **Incoming group call** from any workspace page, including Friends, Inbox, Settings or a different group. **Accept** joins and opens the group. **Decline** dismisses the invitation for this device. **Join call** still works later while the call has capacity. A device can participate in one call at a time. If the deployment allows multiple slots, select a numbered call or choose **Start another call**.
3. **Mute** disables the shared outgoing audio track. **Unmute** enables it again. A participant can listen while muted. **Speaking** and the green outline follow live audio levels. Multiple tiles can light up. Background noise can trigger the indicator and silence gives no information about another user's mute switch.
4. Continue sending messages and attachments or switch pages. Outside the call's group, use **Return to call**, mute or leave from the compact controls. **Leave call** stops capture and playback immediately. The call continues until the last participant departs. Signing out, losing access or closing the owner tab also releases local media.

![Incoming group call on the Friends page, showing the group and verified caller](images/voice-incoming.png)

![Three participants speaking in the mint-green panel above the message thread](images/voice-active.png)

These captures use synthetic accounts and generated microphone tones on a local HTTPS stack.

## Browser and sound settings

Use a secure origin with working WebRTC, Web Audio, Web Locks and microphone access. The automated media runs use desktop Chromium on Linux. Other browser engines, mobile background behavior, physical hardware and public network paths require separate validation. A suspended or closed tab cannot deliver reliable calls. These are in-app notifications with no offline push service.

The owner tab synthesizes a short two-note pattern every 3.4 seconds while one or more notifications are pending. If autoplay is restricted, the card remains available. Select **Enable call sounds** to resume the chime or **Enable audio** for blocked playback in a call. Check browser site permissions and system audio settings. Receiving a notification never requests capture. Only **Call**, **Start another call**, **Accept** and **Join call** initiate microphone access.

To avoid direct address disclosure, enable **Settings → Manage devices → Relay only** before starting or joining. The device preference is stored locally. Temporary ICE credentials stay in memory. Relay-only mode requires a working TURN path and stays in effect during retries. The relay can see network metadata. Direct connections can reveal IP addresses to other participants.

## Identity and session

1. Use the existing `__Host-chat-session` cookie with the normal signup or sign-in, root approval, device enrollment, and group membership flows. Browser fetches use same-origin credentials. Every POST requires the matching `Origin` and `X-Chat-CSRF: 1`. The browser supplies Origin and the HttpOnly cookie. No bearer token, account ID or device secret is accepted in place of the browser session.
2. Obtain local `account_id` and `device_id` from `GET /api/browser/session`. Wait for enrollment, approval and actual admission to the group's current encryption roster. Use `GET /api/groups/{group_id}/roster?voice=true` and locally verified group state. Equal-member groups require the account and its device leaf. Legacy groups use the current device roster.
3. Render `username` for a person. Track device connections separately by `(call_id, device_id, generation)` even when a deployment enables multiple devices on one account. A device ID is the protocol user ID, including the `browser-` prefix. A generation is a random participation UUID. A socket ID is private to the server.
4. Require an independently trusted mapping from device IDs to signing keys and current group leaves. Use the group's verified membership material and the existing pinned identities. Validate account mappings against the trusted roster. Treat names as labels. A fresh directory or call response supplied by the signaling server alone cannot establish trust. If keys change unexpectedly, stop and resolve the trust failure before negotiating.

`GroupChat` exposes the public signing keys from each locally applied Welcome and Commit chain. It checks the group ID, leaf indexes and its own enrolled key. `voiceTrust.ts` intersects those leaves with approved browser devices on the current group roster. The opt-in roster adds `signing_public_key_b64` and an account binding for eligible devices, including legacy members. A newer server roster can remove access immediately. New members must first appear in verified local state. Account labels and initial identity enrollment still depend on the application's existing trust model.

## HTTP contract

All paths below start with `/api`. Percent-encode path components. All POSTs have **no request body**. Parameters after `?` are query parameters. Times are UTC ISO 8601 strings unless noted. Do not cache responses. The server publishes these models in `/openapi.json`.

| Request | Success and client action |
| --- | --- |
| `POST /groups/{group_id}/calls?slot=1` | 200 `CallView` with the caller already participating. The one-based slot defaults to 1. An identical start while the same creator device and session participate returns that call. |
| `GET /groups/{group_id}/calls/active` | 200 `{calls: CallView[], call_limit: number, limits: VoiceLimits}` ordered by slot. An empty array means idle. Use this at startup, on resync and after conflicts. |
| `POST /calls/{call_id}/join` | 200 `VoicePeer`. An existing participation in this session returns the current generation. A fresh join clears dismissal. |
| `POST /calls/{call_id}/decline` | 204. Suppress the notification for this device. This does not remove an active participant or prevent joining later. |
| `POST /calls/{call_id}/leave?generation={uuid}` | 204. Supply the most recently bound generation. A retry after departure or for an obsolete generation is harmless. |
| `GET /calls/{call_id}/participants` | 200 `VoicePeer[]` with current leases, including recovering peers. Authorized group devices may read this before joining. |
| `POST /calls/{call_id}/turn-credentials?relay_only=false` | 200 `TurnCredentials` for the participating device and session. Call again to renew. A value of `true` returns only TURN URLs and relay policy. |

`VoiceLimits` reports `reconnect_seconds`, `actions_per_minute`, `signals_per_minute`, `signal_bytes_per_minute`, `frame_bytes`, `sdp_bytes`, `candidate_bytes` and `queue_size`. See the [configured bounds](voice.md#settings). The server enforces account and device admission atomically, including races with other sessions.

`CallView` embeds the requesting session's `VoicePeer` as `participation`, or `null` if this session is outside the call. The optional `creator_device_id` comes from the stored call. The browser displays a caller name only when it can resolve that ID against its verified group roster. Otherwise it displays the group alone. Neither a socket notice nor participant ordering supplies a caller name. The following illustrative response shows a newly reserved place.

```json
{
  "call_id": "b7000000-a000-4000-8000-000000000001",
  "group_id": "lounge",
  "slot": 1,
  "created_at": "2026-12-16T14:00:00Z",
  "creator_device_id": "browser-00000000000000000000000000000001",
  "status": "active",
  "participant_count": 1,
  "participant_limit": 20,
  "dismissed": false,
  "participation": {
    "account_id": "ac000000-a000-4000-8000-000000000001",
    "username": "alice",
    "device_id": "browser-00000000000000000000000000000001",
    "generation": "ed700000-a000-4000-8000-000000000001",
    "joined_at": "2026-12-16T14:00:00Z",
    "connected": false
  }
}
```

A lease counts toward capacity even during recovery. `connected` means the participant has a current authenticated signaling socket. It says nothing about actual audio or ICE connectivity. By default a group has one active slot, a call permits 20 participating devices and an account can occupy one place across the entire service. There are no host privileges or recording controls.

### Errors

Errors normally contain `{"detail":"…" }`. Handle status codes and avoid parsing message strings.

| Status | Handling |
| --- | --- |
| 401 | Invalid, expired or revoked session. Close affected peers and run normal session recovery. |
| 403 | Check Origin and CSRF, device approval, current group access, and participation for TURN. |
| 404 | Call unavailable, inaccessible or already collected. Clear stale local state. |
| 409 | Slot occupied, account/device busy, capacity reached or call ended. Refetch active slots. Only join an existing call with user intent. |
| 422 | Incorrect ID, slot or query syntax. Correct the request before retrying. |
| 429 | Pause until `Retry-After` seconds have elapsed. Reopening the socket does not reset an account budget. |
| 503 | Service unavailable, including an unconfigured relay. Back off. Never silently weaken requested relay-only privacy. |

## State transitions and events

Open `wss://<same-host>/api/browser/live` with the existing session, exact Origin and WebSocket subprotocol **`voice.v1`**. Check the selected protocol. Use one active signaling owner per device across tabs. Without this opt-in the live socket retains its original behavior. Distinguish the plain text initial `sync`, later `sync` hints and `heartbeat` messages from JSON. Continue normal sync handling. No client heartbeat frame is required.

1. From idle, inspect the active slots. Show an incoming notification for an active call only when the device has neither dismissed it nor joined. Declining leaves the slot discoverable. Starting or joining reserves a place. Acquire user consent for microphone use before negotiating.
2. Within the configured grace period, send the following text JSON using the returned generation. Starting a call already includes joining it.

```json
{"type":"voice.bind","call_id":"b7000000-a000-4000-8000-000000000001","generation":"ed700000-a000-4000-8000-000000000001"}
```

3. Wait for `voice.bound`. Adopt the generation in the acknowledgment, which can differ from the request during recovery. A repeated bind on the same socket keeps its generation. Fetch the participant list and reconcile events received around this snapshot. Buffer at most a small bounded set while synchronizing. Never apply signaling without matching local and remote active generations.
4. Set up peer connections only to other connected devices in this call. Recheck membership on sync hints and after interruptions. A recovering peer retains its place. The last explicit departure, expiry or removal ends the call. The creator can leave at any time.

| Server JSON `type` | Additional fields | Required behavior |
| --- | --- | --- |
| `voice.call.started` | `group_id, call_id` | Refetch the group's active list before notifying. |
| `voice.call.ended` | `group_id, call_id` | Close every connection for this call, stop capture and clear the notification. |
| `voice.bound` | `call_id, participant: VoicePeer` | Acknowledge the local binding and its authoritative generation. |
| `voice.participant.joined` | `group_id, call_id, participant: VoicePeer` | Add a reserved peer. Wait for readiness. |
| `voice.participant.ready` | Same as joined | The peer's first socket is bound. Begin negotiation. |
| `voice.participant.reconnected` | Same as joined | Close the previous connection and discard old signaling state. Refetch if the generation is ambiguous. |
| `voice.participant.left` | `group_id, call_id, device_id, generation` | Close the matching generation on explicit leave. |
| `voice.participant.removed` | Same as left | Close immediately on invalidation, expiry or socket replacement, including removal of this tab. |
| `voice.error` | `code` of `rejected` or `rate_limited` | A bind or signal failed. Reconcile via HTTP. Back off on rate limits. There is no per-frame success reply for signals. |

Call events go to eligible online group devices. Peer updates are scoped to bound participants. A displaced socket may receive an instruction to forget its own previous generation. Ignore departures for an older generation. Complete group deletion also terminates affected connections. Reconcile if an event is missed or arrives during an HTTP operation.

Close code 1008 indicates invalid authorization, protocol, malformed data or a socket budget violation. 1009 indicates an oversized frame. 1012 or 1013 indicates interruption, overload or a slow consumer. A failed handshake can appear as a generic network error. Use bounded exponential backoff with jitter, check the session and re-fetch active calls before attempting another bind.

## Signed signaling

Both directions use one text frame `{"signal":VoiceSignal,"signature":"<standard padded base64>"}`. The event name is **inside** `signal.type`. There are no top-level sender fields. Use the shared SecurityTS exports. The example is an unsigned `VoiceSignal` for a completed ICE gathering cycle. Substitute the current Unix second and actual identifiers.

```json
{
  "version": 1,
  "type": "voice.signal.ice_complete",
  "context": {
    "group_id": "lounge",
    "call_id": "b7000000-a000-4000-8000-000000000001",
    "sender_account_id": "ac000000-a000-4000-8000-000000000001",
    "sender_device_id": "browser-00000000000000000000000000000001",
    "sender_generation": "ed700000-a000-4000-8000-000000000001",
    "recipient_account_id": "ac000000-a000-4000-8000-000000000002",
    "recipient_device_id": "browser-00000000000000000000000000000002",
    "recipient_generation": "ed700000-a000-4000-8000-000000000002",
    "connection_id": "644705f5b15dbf3eede34b3e21abcf0a77a9338c77c9bf50d3fa5c83455c5596"
  },
  "negotiation_id": "be000000-a000-4000-8000-000000000001",
  "sequence": 8,
  "issued_at": 1797429600,
  "payload": {}
}
```

| `signal.type` | Exact `payload` |
| --- | --- |
| `voice.signal.offer` | `{"sdp":"<exact local offer SDP>"}` |
| `voice.signal.answer` | `{"sdp":"<exact local answer SDP>"}` |
| `voice.signal.ice_candidate` | `{"candidate":"candidate:1 1 udp 2130706431 192.0.2.1 3478 typ host","sdpMid":"0","sdpMLineIndex":0,"usernameFragment":"abcd"}` |
| `voice.signal.ice_complete` | `{}` marks end of candidates for this negotiation |
| `voice.signal.restart` | `{}` requests a coordinated ICE restart |

Send one audio section with WebRTC DTLS-SRTP, ICE credentials and a valid SHA-256, SHA-384 or SHA-512 certificate fingerprint. Use `a=setup:actpass` for offers and `active` or `passive` for answers, as specified by [JSEP](https://www.rfc-editor.org/rfc/rfc9429.html). Use native [ICE attributes](https://www.rfc-editor.org/rfc/rfc8839.html) at session or media level, with a 4–256 character ufrag and 22–256 character password. Keep native line endings. The description must fit 512 printable ASCII lines of at most 4098 characters including the field prefix. Do not add video, data channels, media bytes or key material. Use one candidate per frame, with `candidate:` and no `a=` prefix. All four candidate keys are required. `sdpMid` and `usernameFragment` may be null. Use index 0 for the sole media section. TCP candidates must include `tcptype`. A candidate's inline `ufrag` must agree with a non-null `usernameFragment`. IP addresses and mDNS `.local` hostnames are accepted. Convert the browser's end-of-candidates indication to `ice_complete`. Apply the [server byte and rate limits](voice.md#settings) before sending. Empty, duplicate or extra fields can cause the socket to close.

### Signing and verification

- Use canonical lowercase UUID strings. Compute `voiceConnectionId(local.generation, remote.generation)`. This is lowercase hex SHA-256 over ASCII `6200 voice peer v1`, a zero byte, the smaller generation in lexical order, a zero byte and the larger generation. Both peers share the ID throughout renegotiations. A new generation creates a new ID.
- Create a unique `negotiation_id` UUID per offer. The answer and both sides' candidates and completion frames use that same ID. A restarting offerer may announce the restart with `restart` and the new ID before its offer. The announcement does not authorize an SDP change. Ignore candidates and responses for rolled-back, ignored, superseded or unknown negotiations.
- Allocate positive JavaScript safe-integer `sequence` values in **one increasing stream across all recipients of the sending generation**. Serialize signing and sends in that order. The tuple `(sender_generation, sequence)` uniquely identifies a message. Gaps are normal at an individual recipient. Use integer Unix seconds for `issued_at`. Only a 60-second difference in either direction is allowed. Never retry an already forwarded message. A repeated bind of the same socket does not reset its sequence.
- Use `ClientSecurity.signVoiceSignal(signal)` with the enrolled device. Encode the returned 64 signature bytes using standard padded base64. The signature is Ed25519 over `voiceSigningBytes(signal)`, the ASCII domain `6200 voice signal v1`, one zero byte and compact recursively key-sorted ASCII JSON with Python-compatible Unicode escaping. The helper includes the entire context and payload, including all fingerprints, byte-for-byte SDP strings, candidate metadata, version, IDs and counters. Never normalize or edit SDP between signing and applying it.
- On receive, validate shape and limits, derive an **expected** context from the current call, the local bound identity and the locally trusted remote roster entry. Check this is an incoming message addressed to this exact generation. Use `verifyVoiceSignal(signal, signatureBytes, trustedIdentity, expected, lastSequence, nowSeconds)`. The trusted credential is the UTF-8 device ID and the signing key is the pinned Ed25519 public key. Never copy the packet's claimed identity into the trust store. The API compares the sender to its authenticated socket, checks both current leases, re-derives the context and verifies the signature too.
- Serialize receive processing for each remote generation. Initialize its high-water mark to zero, advance only after verification, reject lower or equal sequence numbers, and retain the mark through all renegotiations. Recheck generation after every asynchronous operation. Apply a verified frame only to its intended peer and negotiation. Drop invalid, stale or ambiguous data. Never pass unverified data to `setRemoteDescription` or `addIceCandidate`. A malicious signaling intermediary can delay or suppress traffic. Forged identity bindings or malicious JavaScript delivered by the origin defeat this protection if the client accepts them.

Python equivalents are `ClientSecurity.sign_voice_signal`, `voice_connection_id`, `voice_signing_bytes` and `verify_voice_signal(..., last_sequence=..., now=...)`. The shared libraries authenticate payloads. The endpoint and browser additionally enforce WebRTC semantics and resource bounds.

### Perfect negotiation

Follow the [WebRTC perfect negotiation pattern](https://developer.mozilla.org/en-US/docs/Web/API/WebRTC_API/Perfect_negotiation) and [JSEP](https://www.rfc-editor.org/rfc/rfc9429.html).

1. Choose the lexically larger ASCII device ID as **polite**. The smaller ID can initiate the first offer. Both may later raise `negotiationneeded`. Serialize description changes per peer, tracking `makingOffer`, `isSettingRemoteAnswerPending` and ignored negotiation IDs.
2. Before creating a local offer, set `makingOffer`. Use `setLocalDescription` and sign the resulting local SDP with a fresh negotiation ID. Queue gathered ICE locally until its signed description has been sent. Clear `makingOffer` in cleanup even on failure.
3. An incoming verified offer collides when making an offer or when signaling is unstable without a pending remote answer. The impolite peer ignores the colliding offer and its ICE. The polite peer rolls back its own offer, discards its pending candidates, accepts the remote offer and responds with a signed answer for the remote ID. Apply a verified answer only to its outstanding local offer.
4. Queue verified ICE only for a known negotiation awaiting its remote description. Limit the queue by size, count and age, for example 64 candidates, 128 KiB and 10 seconds per peer. Check the applicable ICE username fragment against the selected description. Flush in order after applying the description. Apply end-of-candidates after any queued candidates. Discard stale queues on rollback, restart or closure. Sign and send the next candidate without mutating earlier signed objects.
5. On failure or an interface change, coordinate a restart using `restart` and `restartIce()` followed by another signed offer. Only the announcing peer needs to originate the restart offer. Resolve simultaneous attempts with the same polite rule. Do not create a second concurrent connection for the same generation pair. A seven-message chat epoch change alone has no effect on WebRTC. Always enforce actual membership changes.

## ICE configuration and teardown

An illustrative credential response uses placeholders for the private values.

```json
{
  "ice_servers": [
    {"urls":["stun:turn.example.org:3478"]},
    {
      "urls":["turn:turn.example.org:3478?transport=udp","turn:turn.example.org:3478?transport=tcp","turns:turn.example.org:5349?transport=tcp"],
      "username":"<expiry>:<opaque-user>",
      "credential":"<temporary-password>"
    }
  ],
  "ice_transport_policy":"all",
  "expires_at":"2026-12-16T14:15:00Z",
  "renew_at":"2026-12-16T14:10:00Z"
}
```

- Map `ice_servers` directly to `RTCConfiguration.iceServers` and `ice_transport_policy` to `iceTransportPolicy`. TURN TLS is present only when enabled. Request once per participating device and share the result across its peers. Keep it only in memory. Never request credentials separately for each peer.
- Use `all` for normal ICE selection. Direct paths can disclose addresses to peers. For privacy, request `relay_only=true` and enforce `relay` before creating the connection or gathering candidates. Omit direct candidates, including any in SDP, and fail closed if relay configuration fails. Never edit signed data to strip candidates. Changing to relay-only cannot undo prior address disclosure. Rebuild affected connections with the privacy policy in place.
- Schedule renewal at `renew_at` with bounded retries and deduplicate concurrent renewals. Apply new configuration to existing connections via `setConfiguration` and coordinate fresh ICE where necessary before expiry. An existing TURN allocation may survive credential expiry or application revocation. Never log passwords, candidates, SDP or raw events.
- On socket interruption, stop accepting new signaling, suspend media if current authorization cannot be confirmed, and reconnect within the grace period (45 seconds by default). The server sends heartbeat or sync hints at least every 15 seconds under normal load. Use a bounded watchdog. After cookie renewal reconnect using the new cookie. Retrieve the current participation via active calls, rebind, await `voice.bound` and resync the roster. A replacement socket rotates generation. Close obsolete peers, reset generation-specific counters and re-negotiate under the new context. A different tab's binding can displace this one. Avoid automatic takeover loops.
- After grace expiry, an old bind is rejected. If still authorized and the call exists, request a fresh join with user intent. If the group or call disappeared, return to idle. Never infer authorization from continuing receipt of audio.
- On leave, stop capture and close peers immediately. Send `leave` with the latest generation and retry only for that generation. On peer removal, close its connection and discard candidates, queued tasks, replay marks, timers and media elements for that generation. On local departure, revocation, group loss, sign-out or call end, also stop local tracks, cancel renewals and retries, remove listeners and clear credentials. Keep the shared browser live connection for ordinary application use where still authorized.

The application server cannot forcibly terminate an already established direct or relayed audio path. Enforcing departure and revocation on every authorized endpoint is a required part of the browser implementation.

## Implementation and resource bounds

The [voice modules](../BrowserClient/src/voice/) belong to the signed-in workspace. Navigation replaces presentation components and keeps the service alive. Reloading, closing the tab and signing out tear it down. The browser never automatically turns on a microphone after a reload.

| Area | Behavior |
| --- | --- |
| Ownership and live updates | `useVoiceCalls` holds a device-scoped Web Lock. The owner opts into `voice.v1` after checking approval. Waiting tabs use ordinary live updates and can take ownership when the lock is released. The shared live connection has a 40-second watchdog, jittered exponential reconnect delays starting at 250 ms and a 5-second base cap. Repeated voice handshake failures allow regular chat to resume during a one-minute cooldown. |
| Discovery | `VoiceDirectory` reads active slots at startup and after reconnect. Notices trigger coalesced reads. Heartbeats recheck the current call, selected group, known active calls and a rotating background group. Three groups may refresh at once. Background reads reserve budget for user actions. The browser keeps one entry per active slot and displays at most eight pending cards at a time. Dismissals for ended calls are discarded. Authorization failure hides a card immediately. Two consecutive transient read failures suspend ringing until the next verified snapshot. |
| Joining and leaving | `VoiceCallService` serializes user intent through permission and admission. A late microphone grant is stopped. A late successful join is released by generation. After an ambiguous network failure the client checks for a matching unbound lease. Unreachable leases expire through server cleanup. `VoiceSession` binds the socket, verifies the snapshot, owns one microphone track and shares one temporary ICE configuration across all peers. |
| Negotiation | `VoiceSignaling` allocates a single sequence stream per binding. `VoicePeerConnection` serializes native changes, keeps 32 retired negotiation IDs and uses at most three automatic recovery attempts per failure before offering **Retry audio**. Generation changes replace the peer and invalidate old work. Credential refresh uses bounded retries within the remaining lifetime. |
| Queues | Synchronization and peer work queues each allow at most 64 items or the smaller configured queue limit, 512 KiB and 10 seconds. A negotiation bounds each pending ICE direction to 64 candidates, 128 KiB and 10 seconds. The socket checks buffered bytes and sends since the last drain, with a 10-second backlog watchdog. No historical audio buffers, SDP logs or candidate logs are kept. |
| Playback and activity | Each remote track has its own audio element. A connected indication requires a connected peer, an unmuted live receiving track and playing audio. The local participant counts when its capture and participation are ready. A shared Web Audio context measures 2,048-sample windows every 40 ms. Defaults are a normalized RMS threshold of 0.018, 55 ms attack and 330 ms release. Only state changes reach React. The sample array is reused and cleared. Activity stays local. |

The device releases its tracks, players, Web Audio nodes, peer connections, pending queues and timers on teardown. Muting intentionally keeps the microphone track open. The separate ringtone context exists only while calls are pending. Neither audio nor speaking indicators are sent over the application socket. Message attachments keep their existing encrypted storage path.

## Automated checks

Install the [test prerequisites](../README.md#run-tests-from-a-clean-checkout). Run these commands from the repository root.

```sh
python run_all_tests.py
python -m BrowserClient.tests.serve_voice
npm --prefix BrowserClient test -- tests/voice.test.ts
```

The first command includes both voice suites and the server, relay, migration, authentication, messaging, compiler and interoperability checks. Use the other commands to isolate the HTTPS suite or the browser-level checks. To focus on relay-only calls, run `python -m BrowserClient.tests.serve_voice --grep "relay only|invalid TURN"`.

- [HTTPS scenarios](../BrowserClient/tests/voice.integration.ts) use independent Chromium contexts, a generated microphone tone, the production frontend bundle, Caddy, FastAPI, a migrated PostgreSQL database and coturn. They check RTP packets in both directions, decoded audio energy, simultaneous speakers, selected relay pairs, credential renewal, colliding offers, authorization changes and cleanup. Tests inject permission, autoplay and network failures. Only attachment object storage uses the in-memory test fixture. Use `python run_all_tests.py --with-media-server` for the separately configured live development Garage checks.
- [Browser-level checks](../BrowserClient/tests/voice.test.ts) exercise the real signature verifier and native WebRTC boundary with invalid or replayed frames, identity changes, queue limits and React Strict Mode. Layout fixtures render 20 and 64 synthetic participants from 320 to 1440 pixels wide.
- The isolated stack generates temporary credentials, random loopback ports, a private CA and an audio file. Its cleanup removes test volumes and containers after success or failure. Tracing is disabled for voice sessions. Successful runs save synthetic incoming and active screenshots under `BrowserClient/test-results/voice/` until Playwright next clears its output directory.

Live validation covers a three-browser mesh and a separate two-browser relay-only path on one host. A list of 64 tiles exercises layout only. Production network reachability, sustained simultaneous calls at the configured maximum and performance on mobile devices remain deployment-specific. See [mesh cost and relay sizing](voice.md#data-paths).

# Group voice service

Group Chat supports hostless audio calls from an approved browser. See the [browser walkthrough, screenshots and protocol](voice-frontend.md) for call controls, incoming notifications, signed negotiation, recovery and cleanup.

## Data paths

- Each participating device creates one bidirectional audio-only WebRTC peer connection to each other device. A call of `n` devices uses `n × (n − 1) / 2` connections. At the default limit of 20 this is 190 connections and up to 19 outgoing audio streams per browser. CPU, uplink and mobile battery can constrain a mesh well before this limit.
- Caddy proxies HTTPS and WSS to FastAPI. The API handles identity, admission, notification, signaling and temporary credentials. It has no media socket, codec, recording function or audio storage. Voice traffic has no relationship to the attachment store.
- The browser's ICE agent tries direct connectivity by default. STUN discovers mapped addresses. TURN allocates a reachable relay when direct checks fail. A client can explicitly request relay-only mode. Direct candidates can expose IP addresses to peers. Relay-only mode still reveals addresses and timing to network operators and coturn. Set the browser policy before gathering and avoid sending direct candidates in that mode.
- WebRTC authenticates DTLS certificates using the negotiated fingerprints and protects audio with DTLS-SRTP. Coturn forwards encrypted datagrams. See the [WebRTC security architecture](https://www.rfc-editor.org/rfc/rfc8827.html) and [TURN protocol](https://www.rfc-editor.org/rfc/rfc8656.html).
- The existing Ed25519 device key authenticates the exact SDP, including fingerprints, ICE data and routing context. Both endpoints must independently verify the other device against a trusted identity. The backend also verifies inbound signatures. The server cannot vouch for itself against a malicious signaling service. A compromised application origin serving altered JavaScript can defeat client-side verification. That threat needs independent code delivery integrity. No messaging secret, sender ratchet or server-issued media key is involved.

## Authorization and lifetime

Use the secure browser session and existing enrollment and root approval flows. Each operation checks account, bound device, revocation, approval, the registered signing key and the device's current encryption leaf. Equal-member groups also require an active account membership. In legacy groups the current device roster defines membership. A pending device join gives no call access. Desktop bearer tokens do not authorize voice.

Any eligible member can start a call and occupy its first place. The creator metadata supports retries and confers no authority. Any eligible member can dismiss a notification and join later. Leaving is generation-specific. Once the last participant is removed the call ends, including when its creator left earlier. A new call gets a fresh ID. One device may participate in one call at a time. The account limit spans **all groups and calls**. Each group has one numbered slot by default. Raise the limit to enable additional explicit slots.

PostgreSQL is the coordination point for all workers. The migration `0017_voice_calls` follows `0016_media_attachments`. The Compose migration job runs before the API. For a standalone server use `python -m alembic -c Server/alembic.ini upgrade head` with the existing database environment.

| Table | Contents and lifetime |
| --- | --- |
| `voice_calls` | Group slot, UUID, nullable creator references, creation and end times. A partial unique index reserves each active slot. Ended rows expire after a short retry window. |
| `voice_participants` | Current device and account, account slot, session and socket IDs, timestamps, random generation and one sequence counter. The active-call foreign key prevents joining an ended call. Departure deletes the row. |
| `voice_dismissals` | Device and call pair. Cleared on join, revocation, removal or call end. |
| `voice_request_windows` | One minute and bounded counters per account, shared across workers and retries. Obsolete rows are reclaimed. |

The existing `browser_live_connections` table gains a `voice_enabled` flag. Existing connections default to ordinary sync, receive no voice frames and use no voice subscription capacity.

Admission serializes on the account budget row and locks relevant groups in a consistent order. A failed admission rolls back its partial changes. The slot constraints and transactional counts also apply to concurrent requests on separate workers. Encryption roster publication and device revocation share the existing locking protocol. A seven-message epoch rotation alone leaves the voice peers in place.

A newly admitted device must bind its socket within the grace period. Heartbeats renew the lease with a heartbeat interval of headroom. A disconnected socket gets the configured grace period. If a worker crashes, the last renewal expires without a disconnect callback. On a replacement socket, a successful bind rotates the generation and clears that sender's sequence counter. Sessions and roster authorization are checked again on delivery. Sign-out, device revocation and membership removal withdraw server authorization and publish departure instructions. Expired identities fail authorization immediately. Periodic reconciliation also removes invalid rows, ends empty calls and prunes history. Each worker runs one cancellable task, with row locking and `SKIP LOCKED` to share cleanup. API access reconciles the group synchronously.

The existing PostgreSQL listener carries transient, socket-addressed events across workers. Large signed frames are split under the [NOTIFY payload limit](https://www.postgresql.org/docs/current/sql-notify.html) within one transaction. Keep this database private to trusted roles, protect any off-host database connections with TLS and disable logging of request/SQL parameter bodies. SDP and ICE reveal networking information to the signaling service. They never enter chat history, the application tables or an offline delivery queue. A bounded live inbox, a five-second write deadline and a transport frame ceiling prevent slow peers from building up a backlog. A disconnected listener forces clients to resynchronize.

FastAPI can stop new signaling and credential issuance. It cannot stop already established peer media or force peers to obey a revocation. Clients must promptly close affected connections, fail closed when authorization is uncertain and reconcile after interruptions. A participant could record audio independently of this service.

## Local development

1. Follow the [HTTPS stack setup](../README.md#start-the-https-stack). Generate a separate secret with `python -c "import secrets; print(secrets.token_hex(32))"`. Keep it in the untracked `.env`. Use a different secret for every deployment.
2. Set `COMPOSE_PROFILES=voice` and `TURN_SHARED_SECRET` to the 64 hex characters. Leave the development address settings at their defaults. With both values blank the rest of the stack works and credential requests return 503.
3. Run the following commands from the repository root. Use quiet validation because expanded Compose configuration contains secrets.

```sh
docker compose --profile voice config --quiet
docker compose up --build -d --wait
docker compose ps
```

The pinned coturn image runs on a dedicated bridge, with a read-only filesystem, temporary configuration in memory, no persistent user database and a STUN health check. Development requires a loopback host binding and no advertised public IP. An exception for the relay's own isolated container address allows two local TURN allocations to communicate. The Docker gateway and the rest of the private network remain blocked. This setup is for clients on the same machine. No external address discovery service is required.

Open [https://localhost:8443](https://localhost:8443) with two different profiles, accept a group invitation and wait for both clients to apply their signed membership changes. Select **Call** on one device and **Accept** on the other. For a loopback relay check, first select **Settings → Manage devices → Relay only** on both profiles. This applies before the browser creates a peer or gathers ICE candidates. A new choice takes effect on the next call. Leave an existing call before changing it.

## Public deployment

Configure a dedicated IPv4 DNS name and reachable address for coturn. Keep the application's existing HTTPS origin and TLS configuration. Example overrides for an operator-managed environment follow. Replace the documentation address, hostnames and mount path. Supply `TURN_SHARED_SECRET` separately to both API and relay. Never reuse a database password.

```dotenv
COMPOSE_PROFILES=voice
TURN_MODE=production
TURN_HOST=turn.example.org
TURN_REALM=turn.example.org
TURN_BIND_ADDRESS=0.0.0.0
TURN_PUBLIC_IP=192.0.2.67
TURN_TLS_ENABLED=true
TURN_TLS_DIRECTORY=/srv/chat/turn-tls
TURN_MIN_PORT=49160
TURN_MAX_PORT=50183
TURN_USER_QUOTA=64
TURN_TOTAL_QUOTA=768
TURN_BPS_CAPACITY=98304000
```

Put the certificate chain in `fullchain.pem` and the matching unencrypted private key in `privkey.pem` inside a dedicated, read-only mount. Limit access to the deployment operator and the container's unprivileged user. Use a certificate trusted by clients and valid for `TURN_HOST`. The startup script checks expiry and key correspondence. Recreate coturn after renewal and verify a TLS allocation. Changing secrets or ports requires updating and recreating the API and relay together. This disrupts active allocations. Protect Docker access, environment files and diagnostic output as secrets.

### Firewall and NAT

These are operator actions. The project makes no host firewall, router or cloud policy changes.

| Inbound ports | Destination and purpose |
| --- | --- |
| TCP 443 or the configured web port | Caddy for HTTPS and WSS |
| UDP and TCP `TURN_PORT`, default 3478 | coturn STUN and authenticated TURN client connections |
| TCP `TURN_TLS_PORT`, default 5349 | TURN over TLS when enabled. Keep this port closed otherwise. |
| UDP `TURN_MIN_PORT` through `TURN_MAX_PORT` inclusive | Allocated relay endpoints, including clients connecting over TCP or TLS |

Forward the same port numbers through each NAT boundary. Allow return traffic and outbound UDP to permitted Internet peers. The Docker port publications preserve the relay range. The server maps `TURN_PUBLIC_IP` to its bridge relay IP. Ensure the public address is routable, hairpin NAT works for two peers using the same relay, and DNS resolves from all client networks. A reverse proxy for HTTPS cannot forward the UDP relay range. Validate from two independent networks after deployment. An allocation reporting the intended public IP by itself does not establish that the firewall or NAT path works.

The relay denies loopback, private, link-local, shared, multicast, reserved and IPv6 peer destinations. TCP and TLS are client transports only. Peer relay traffic is UDP. There is no published admin interface. Add deployment-specific egress controls for infrastructure reachable on public addresses, including the host's own services. Use a dedicated relay IP and block any additional sensitive destinations. Consult the [pinned coturn configuration reference](https://github.com/coturn/coturn/blob/4.19.2/examples/etc/turnserver.conf).

Budget relay ports, quotas, memory and actual outbound bandwidth together. Two relayed ends per mesh edge at 20 devices can consume 380 allocations before extra interfaces, transports and restarts. The small default range is for development and light fallback use. A larger published Docker range can itself consume significant host resources. Load-test the target topology and adjust the conservative container limits in `compose.yaml` where necessary.

## Settings

Copy the defaults from [`.env.example`](../.env.example). Apply the same server settings across workers. Quantities are per account across devices unless specified. The limits apply to new admissions, so drain calls before lowering capacity.

| Server variable | Default | Meaning and range |
| --- | --- | --- |
| `VOICE_MAX_PARTICIPANTS` | 20 | Devices per call, 2–64 |
| `VOICE_MAX_CALLS_PER_GROUP` | 1 | Concurrent slots per group, 1–8 |
| `VOICE_MAX_DEVICES_PER_ACCOUNT` | 1 | Simultaneous participating devices globally, 1–8 |
| `VOICE_RECONNECT_SECONDS` | 45 | Initial binding and reconnect grace, 5–300 seconds |
| `VOICE_CLEANUP_SECONDS` | 10 | Time between sweeps, 1–60 seconds |
| `VOICE_HISTORY_SECONDS` | 300 | Ended call retry retention before collection, 60–86400 seconds |
| `VOICE_ACTIONS_PER_MINUTE` | 120 | REST actions, voice socket openings and bindings, 1–1200 |
| `VOICE_STARTS_PER_MINUTE` | 6 | Start requests, including retries, 1–60 |
| `VOICE_CREDENTIALS_PER_MINUTE` | 6 | Credential requests, 1–60 |
| `VOICE_SIGNALS_PER_MINUTE` | 1200 | Signed frame attempts, 1–6000 |
| `VOICE_SIGNAL_BYTES_PER_MINUTE` | 4194304 | Signal byte budget, 65536–33554432 |
| `VOICE_FRAME_BYTES` | 49152 | Inbound UTF-8 JSON limit, 4096–65536 |
| `VOICE_SDP_BYTES` | 32768 | SDP inside the JSON frame, 1024–49152 |
| `VOICE_CANDIDATE_BYTES` | 2048 | One ICE candidate, 256–2048 |
| `VOICE_QUEUE_SIZE` | 64 | Queued events per socket, 1–256, also capped at 512 KiB |
| `VOICE_SOCKETS_PER_WORKER` | 512 | Concurrent voice subscriptions per API worker, 1–4096 |
| `VOICE_SOCKETS_PER_DEVICE` | 4 | Concurrent authorized voice sockets per device across workers, 1–16 |

Use the same Uvicorn transport bounds as [the server image](../Server/Dockerfile) for standalone deployments. The hard maximum is 65536 bytes, the receive queue holds 8 frames and per-message deflate is disabled. Keep the configured frame limit large enough for the encoded SDP and envelope. Server budgets use fixed UTC minute windows. A separate socket budget limits invalid frames before expensive processing.

| Relay variable | Default | Meaning |
| --- | --- | --- |
| `COMPOSE_PROFILES` | empty | Set to `voice` to include coturn at startup and after reset |
| `TURN_SHARED_SECRET` | empty | Independent 32 random bytes as 64 hex characters. Required for credential issuance and relay startup |
| `TURN_MODE` | `development` | Local only, or `production` with an external address |
| `TURN_HOST` | `localhost` | Host or IPv4 address in browser ICE URLs, without a scheme or port |
| `TURN_REALM` | `localhost` | Authentication realm, normally the relay DNS name |
| `TURN_BIND_ADDRESS` | `127.0.0.1` | Docker host IPv4 binding |
| `TURN_LISTEN_IP` | `0.0.0.0` | IPv4 listener inside the container |
| `TURN_RELAY_IP` | automatic | IPv4 relay interface in the container, normally the dedicated bridge |
| `TURN_PUBLIC_IP` | empty | Public IPv4 advertised in production |
| `TURN_PORT` | 3478 | STUN and TURN client port |
| `TURN_TLS_ENABLED` | `false` | Set `true` only with certificates and a reachable TLS listener |
| `TURN_TLS_PORT` | 5349 | TURN over TLS client port |
| `TURN_TLS_DIRECTORY` | empty | Host directory for the mounted certificate and key |
| `TURN_MIN_PORT`, `TURN_MAX_PORT` | 49160, 49223 | Inclusive UDP relay range. Choose non-overlapping ports between 1024 and 65535 |
| `TURN_CREDENTIAL_SECONDS` | 900 | Lifetime of temporary credentials, 60–3600 seconds |
| `TURN_USER_QUOTA` | 48 | Concurrent allocations per pseudonymous account |
| `TURN_TOTAL_QUOTA` | 64 | Total concurrent allocations |
| `TURN_MAX_BPS` | 128000 | Bytes per second per relay session in each direction |
| `TURN_BPS_CAPACITY` | 8192000 | Server bandwidth budget in bytes per second |

TURN uses coturn's shared-secret REST mechanism. The username is `expiry:pseudonym`, where expiry is Unix seconds and the suffix is a stable truncated HMAC-SHA256 of the account ID under a separate domain label. Coturn therefore applies the same user quota across renewals without receiving a chat username. The password is standard base64 of HMAC-SHA1 over that username using the **ASCII hex string** as the key. The client receives only short-lived credentials. Keep clocks synchronized and prevent request bodies, credentials, connection details and signatures from entering logs.

An authenticated participant may renew at `renew_at`, normally ten minutes into a fifteen-minute lease. The relay caps each allocation lifetime at 600 seconds. Browser ICE agents refresh allocations separately. Fresh credentials apply to new allocations. Use an ICE restart when switching an existing connection to fresh credentials.

**Credential expiry is not a media cutoff.** The [protocol test](../Server/tests/turn_integration.py) demonstrates that the pinned relay rejects expired credentials for a new allocation with 401 while an existing authenticated allocation can still refresh for 600 seconds. Subsequent refreshes can extend it further. Revoking an application session stops issuance but cannot withdraw credentials from the relay. A credential already issued can be used for other permitted destinations until expiry. Quotas and egress controls limit that exposure.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Call is disabled | Check the tab that owns voice for this device. Complete root approval and group enrollment, then sync the chat. A full slot, another participation or an account request limit can also prevent admission. |
| The incoming card is silent | Click **Enable call sounds** if shown. Check browser site sound settings, the system output and the tab's mute setting. Keep the signed-in owner tab open. |
| No local audio | Allow the microphone for this HTTPS origin, check the operating system permission and reconnect any missing input device. Leave and rejoin after hardware loss. |
| No remote audio | **Signaling ready** describes the live socket. Check **Enable audio**, the selected speakers and the peer's connection status. **Retry audio** initiates fresh ICE checks after bounded recovery. |
| Voice service unavailable | Verify that the API and coturn use the same separate shared secret and that `docker compose ps` reports healthy services. Check the exact HTTPS origin, clock synchronization, `TURN_HOST`, credentials lifetime and relay quotas. Use quiet Compose validation to avoid printing secrets. |
| Relay-only connection fails | Confirm the advertised host, UDP relay range, client transport ports, network address translation and trusted certificate for TURN TLS. Try the isolated relay test below. The client keeps the requested policy even if allocation fails. |
| A peer stays in reconnecting or the call ends | Check connectivity to `/api/browser/live`, WebSocket subprotocol forwarding, session expiry and current group membership. After the grace period, use **Join call** if the call still exists. Wait out any indicated retry interval. |

## Verification and development reset

Run `python run_all_tests.py` from an activated development environment. The normal run includes PostgreSQL-backed call, authorization, migration and cross-worker tests, Python and TypeScript signatures and interoperability, Docker configuration, real coturn protocol checks, a whole-stack reset and [browser audio tests](voice-frontend.md#automated-checks). `--with-media-server` adds the separately configured development Garage checks. The standalone infrastructure suites use randomized loopback ports, temporary secrets, private Compose project names and disposable volumes. They require local Docker with Linux containers and access to the pinned images. They need no production certificates, public IP or external STUN service.

```sh
python -m pytest -q Server/tests/test_voice.py Server/tests/test_voice_signaling.py Server/tests/test_turn_credentials.py
python -m pytest -q --no-showlocals Server/tests/turn_integration.py Server/tests/reset_integration.py
python -m BrowserClient.tests.serve_voice
npm --prefix SecurityTS run test:interop
```

The first command uses the available fixtures and skips PostgreSQL-only cases without the database test environment. Use the full runner for those cases and migrations. The relay suite tests STUN, UDP and TCP allocations, TLS with a temporary verified certificate, bidirectional synthetic data, credential expiry, quotas, address mapping, startup rejection and private peer denial. The reset suite enrolls a device over HTTPS and binds a voice WebSocket through Caddy on both sides of the reset.

The browser suite exercises three independent Chromium contexts in one audio mesh and two contexts forced through coturn on the same host. Larger participant lists are tested separately for layout. Treat the configured size and bandwidth limits as resource ceilings. Measure real devices and the intended network topology before choosing a deployment size.

To **preview** a development reset, run `python reset_project.py --restart`. The optional `--env-file PATH` selects the Compose environment. Adding `--yes` destroys that project's Compose containers and volumes, including **all** application data and Caddy CA material. It stops coturn even if the profile has been disabled since launch. API process exit drops pending events and caches. Database deletion removes participants, counters, dismissals and calls. Coturn's temporary configuration and allocations disappear with its container. Mounted TURN certificates, environment files and external Garage objects remain untouched. With `--restart` the enabled stack builds, migrates and waits for health. Clear browser site data and trust the new development CA as described in the [startup guide](../README.md#start-the-https-stack). Rotate the operator-managed TURN secret separately to invalidate credentials that could still authenticate on a new relay with the same secret.

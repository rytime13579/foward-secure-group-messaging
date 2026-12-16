# Chat server

Start the [HTTPS Compose stack](../README.md#start-the-https-stack) from the repository root. Caddy serves BrowserClient and sends API requests and WebSocket upgrades to FastAPI. PostgreSQL and FastAPI use only the Compose network. The migration service applies all Alembic revisions before FastAPI starts.

Set `SERVER_PUBLIC_SIGNUP_ENABLED=true` in `.env` to allow new accounts. Set it to `false` and run `docker compose up -d --wait` to close signup. Existing browser accounts use their stored credentials.

Swagger UI lives at `https://localhost:8443/docs` on the default stack. `PUT /api/users/{user_id}` updates the caller's profile. `GET /api/users` includes registered signing keys.

## Browser accounts

Set `SERVER_BROWSER_ORIGIN` to the browser app's exact origin to enable browser sessions. The browser and API should share an HTTPS origin outside loopback. Under `/api/browser`, password signup and sign-in issue an opaque, HttpOnly, Secure, SameSite=Strict cookie. The server verifies the configured Origin and a custom request header for browser writes, including cookie-authenticated group and membership calls. Session renewal rotates the cookie and retains its device binding. Sign-out invalidates the session, and device revocation blocks sessions bound to that device.

A password account can own multiple browser devices. Enrollment requires an Ed25519 signature over a session-specific challenge. Each device gets a separate protocol user ID, signing key, key package, and group leaf when admitted. The Alembic migration adds accounts, devices, and sessions while preserving existing desktop users, bearer credentials, roster IDs, and delivery acknowledgements. Revocation blocks API access right away. In a legacy group, the founder removes the revoked leaf to replace the group's epoch secrets. In an equal-member group, any remaining active device can publish the removal.

## Group voice

Use browser sessions and approved encryption-roster devices for the [voice HTTP and WebSocket API](../docs/voice-frontend.md). The opt-in `voice.v1` subprotocol shares `/api/browser/live` with existing sync hints. See [voice operations](../docs/voice.md) for the call lifecycle, multi-worker cleanup, signed WebRTC signaling, relay configuration, limits, test commands and isolated reset verification.

The React client reads active slots and public signaling limits, resolves the optional creator device against the group roster and binds the current participation generation. `GET /api/groups/{group_id}/roster?voice=true` requires an authorized browser and adds approved device account and signing key bindings. The browser compares these with locally verified group leaves before exchanging audio. Ordinary roster requests keep their previous shape. Run `python -m BrowserClient.tests.serve_voice` from the repository root to exercise the browser, API, PostgreSQL, HTTPS proxy and coturn together.

## People API

The People routes use the browser session cookie. Writes require the configured browser origin and `X-Chat-CSRF: 1`. Account IDs below are UUIDs from `browser_accounts`. Enrollment and the protocol directory at `GET /api/users` use device identities.

| Endpoint | Contract |
| --- | --- |
| `GET /api/browser/discover?q=...` | Returns up to 25 matching accounts as `{account_id, username, relationship}`, excluding the caller. Search trims and lowercases like sign-in, accepts a leading `@`, and matches username fragments literally. Relationships are `none`, `sent`, `incoming`, and `friend`. |
| `GET /api/browser/friends` | Returns accepted friends as `{account_id, username, online, invitable_group_ids}`. Online means at least one unrevoked device has an authenticated, unexpired WebSocket lease. Eligible groups use equal-member policy and require the acting device to be a current member. |
| `GET /api/browser/friend-requests` | Returns pending `incoming` requests and `sent` requests with their status. Each row has `request_id`, `created_at`, `status`, and the other party's `account`. |
| `POST /api/browser/friend-requests` | Takes `{recipient_id}` and returns the recipient in discovery format. Repeated sends report `sent`, crossed sends report `incoming`, and sends to a friend report `friend`. A crossed send leaves the original request for the recipient to decide. |
| `PUT /api/browser/friend-requests/{request_id}/decision` | Takes `{decision: "accept"}` or `{decision: "decline"}`. The recipient can decide from any signed-in device. The same decision returns `204` on retry. A conflicting decision returns `409`. A non-recipient or unknown request returns `404`. A decline allows a new request. |
| `POST /api/groups/{group_id}/invitations/friends/{account_id}` | Creates an account-addressed invitation from an enrolled browser for an accepted friend. The browser must be an active member of the equal-member group. A friend with an active device already in the group is ineligible. |
| `GET /api/browser/devices` | Adds nullable `browser_name`, `os_name`, and `label` to each device. Verified enrollment records recognizable browser and OS names from its user agent. |
| `PATCH /api/browser/devices/{device_id}` | Takes `{label}` and returns the updated device. An enrolled session may name its account's active devices. Labels are trimmed and limited to 64 characters. An empty string or `null` clears the label. |

For equal-member groups, pass the discovery or friends `account_id` as `invitee_account_id` to the group invitation API. Acceptance binds the invitation and its key package to the accepting browser's enrolled device. The Alembic head `0012_merge_people_and_rotation` joins `0008_people_and_devices` and `0011_epoch_rotation_turns`. An upgrade to `head` applies any missing revisions from either branch.

## Invite a member to a legacy group

1. The founder sends `POST /api/groups/{group_id}/invitations` with
   `{"invitee_user_id": "bob"}`. Equivalent retries return the active invitation.
2. Bob polls `GET /api/invitations?direction=incoming&status=pending`. He sends
   `PUT /api/invitations/{invitation_id}/decision` with `{"decision": "decline"}`
   or with `"decision": "accept"` and a fresh signed `key_package`.
3. The founder polls outgoing `accepted` and `claimed` invitations separately,
   then calls `POST /api/invitations/{invitation_id}/claim`. Retries return the
   same package. Clients exchange their signed Commit and encrypted Welcome.
4. The founder publishes the full roster using
   `PUT /api/groups/{group_id}/epochs/{epoch}` with `invitation_id` and
   `member_user_ids`. Each epoch can add one invited member. The server commits
   the roster and marks the invitation completed in the same transaction.
   Retry with the same invitation ID and roster. Rotations and removals
   require only the roster.

A founder can create 20 new invitations per rolling minute across all groups.
Equivalent retries do not use that quota. Pending and accepted invitations
expire after 24 hours. Claimed invitations remain resumable past that deadline.
A package bound to an expired invitation stays reserved to that invitation.
Legacy package-claim records remain in PostgreSQL.

## Registration protocol

A challenge expires after five minutes. Sign a concatenation of
four-byte unsigned big-endian length-prefixed fields in this order:

1. UTF-8 string `6200 registration v1`
2. Canonical lowercase hyphenated challenge UUID text in UTF-8
3. Raw nonce bytes decoded from `challenge_b64`
4. User ID in UTF-8, using the submitted spelling and whitespace
5. Display name in UTF-8, with surrounding whitespace stripped
6. WebSocket URL in UTF-8, using the submitted text
7. Raw 32-byte Ed25519 public key

Send canonical standard Base64 for the public key and the 64-byte Ed25519
signature, including padding. User IDs and display names can contain up to
255 characters and exclude NUL. The listener URL can contain up to 2048
characters and excludes whitespace and ASCII controls. Preserve the exact
issued bearer token. The database digest is SHA-256 of that token's UTF-8
bytes without trimming.

The single-worker API tracks rate limits in memory using the TCP peer
address. Compose disables proxy header processing, so forwarded headers
cannot change the limiter key. The limits are 20 challenge requests and 10
registration requests per peer per 60-second window. Each endpoint keeps
at most 4096 active peer windows. At capacity, new peers wait for a window
to expire. Clients reaching the API through a shared proxy share its limit.

Run the cleanup command periodically to remove expired challenges:

    docker compose run --rm --no-deps --volume "./Server/tools:/app/Server/tools:ro" api python -m Server.tools.prune_registration_challenges

Run `python run_all_tests.py` from the repository root to exercise the API,
including migrations and concurrency on a disposable PostgreSQL database.
See [durable membership delivery](membership-delivery.md) for archive and
membership ordering.

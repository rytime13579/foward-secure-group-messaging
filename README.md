# Forward-Secure Group Chat

BrowserClient is the React and TypeScript client. It uses SecurityTS to encrypt and decrypt messages locally. FastAPI uses SecurityPY to verify signed public key packages and stores encrypted delivery and personal history in PostgreSQL.

## Start the HTTPS stack

Install Docker with Linux containers and Docker Compose 2.24.4 or newer. Run the commands from the repository root.

1. Copy `.env.example` to `.env`. Generate two different values with `python -c "import secrets; print(secrets.token_hex(32))"` and set `POSTGRES_PASSWORD` and `CHAT_APP_PASSWORD`. Keep the existing passwords when reusing an initialized database volume.
2. To allow creation of browser accounts, set `SERVER_PUBLIC_SIGNUP_ENABLED=true`. Start PostgreSQL, apply the Alembic migrations, build BrowserClient from its lockfile, and serve it with Caddy.

   ```sh
   docker compose up --build -d --wait
   ```

3. For the default loopback endpoint, export Caddy's local root certificate and import it as a trusted authority in the browser or operating system on this machine. Use the trust store for the browser profiles that will open the app.

   ```sh
   docker compose cp web:/data/caddy/pki/authorities/local/root.crt ./group-chat-local-ca.crt
   curl --cacert ./group-chat-local-ca.crt --fail https://localhost:8443/openapi.json
   ```

4. Open [https://localhost:8443](https://localhost:8443) and create an account. Use separate browser profiles for distinct devices. See the [BrowserClient guide](BrowserClient/README.md) for invitations, encrypted history, and recovery.

Caddy serves the browser and proxies FastAPI and both WebSockets through the same origin. PostgreSQL and FastAPI have no host port bindings. The API documentation is at [https://localhost:8443/docs](https://localhost:8443/docs). Use `docker compose stop` to stop the stack. Keep the named volumes to retain the database and Caddy's certificates.

For a public site, set `BROWSER_SITE` to its DNS hostname, `BROWSER_BIND_ADDRESS=0.0.0.0`, `BROWSER_HTTPS_PORT=443`, and `SERVER_BROWSER_ORIGIN=https://<hostname>` in `.env`. Point the hostname to the host and allow inbound TCP 443 for Caddy's automatic public TLS certificates. The origin must match the address in the browser exactly. To close public signup once users are registered, set `SERVER_PUBLIC_SIGNUP_ENABLED=false` and run `docker compose up -d --wait`.

For existing desktop data, see the [recovery instructions](BrowserClient/CUTOVER.md).

## Run tests from a clean checkout

Use Python 3.12 or newer, Node.js 22.18 or newer, and Docker Compose. Activate a new Python virtual environment from `python -m venv .venv`, then run:

```sh
python -m pip install -r Server/requirements-dev.txt basedpyright
npm ci --prefix SecurityTS
npm ci --prefix BrowserClient
npm exec --prefix BrowserClient -- playwright install chromium
python run_all_tests.py
```

Playwright also needs Chromium's system libraries. On supported Linux distributions, use `npm exec --prefix BrowserClient -- playwright install --with-deps chromium` to install them. You can instead set `BROWSER_CLIENT_CHROMIUM_PATH` to an installed Chromium executable.

The runner starts disposable Compose projects for PostgreSQL-backed API tests and for the production HTTPS browser flows. Only the direct API test database gets a dynamically assigned loopback port. The browser tests exercise the same built app, TLS, proxy, and PostgreSQL configuration as the startup path. The root command also runs the Playwright production build smoke tests, SecurityPY, SecurityTS, Python interoperability, and all compiler checks.

See the [Server guide](Server/README.md), [Python Security API](SecurityPY/README.md), and [TypeScript Security API](SecurityTS/README.md).

## Garage media storage

Set the following variables in the repository’s `.env` for Compose or export them when using the Python backend directly.

| Variable | Value |
| --- | --- |
| `MEDIA_STORAGE_ENDPOINT` | The Garage S3 API endpoint, including `http://` or `https://` and the port if needed |
| `MEDIA_STORAGE_REGION` | The signing region configured in Garage |
| `MEDIA_STORAGE_BUCKET` | The name of an existing bucket |
| `MEDIA_STORAGE_ACCESS_KEY` | The Garage S3 access key ID |
| `MEDIA_STORAGE_SECRET_KEY` | The matching Garage S3 secret key |

Use a dedicated private development bucket and a key with read and write permissions for that bucket. Designate the bucket for live testing by giving its name a dot- or hyphen-delimited `dev`, `development`, `test`, or `testing` label, such as `chat-media-dev`. Names with a `prod` or `production` label are rejected before the suite contacts Garage. Use the LAN endpoint from a development machine and the WireGuard-reachable endpoint from the application server.

Leave the five storage settings blank to disable attachment storage. Text messaging and existing account and group operations still work. Configure separate private buckets and keys for development and production. The browser transfers ciphertext through FastAPI using the existing authenticated API.

### Attachment limits

Compose passes the following optional variables to the API. Byte counts use decimal bytes unless a MiB value is given.

| Variable | Default | Applies to |
| --- | ---: | --- |
| `MEDIA_ATTACHMENT_MAX_PLAINTEXT_BYTES` | 5,000,000,000 | Plaintext per attachment, configurable up to 5 GB |
| `MEDIA_ATTACHMENT_MAX_MESSAGE_PLAINTEXT_BYTES` | 5,000,000,000 | Combined plaintext per message |
| `MEDIA_ATTACHMENT_MAX_PER_MESSAGE` | 5 | Attachments per message, enforced when message publication is integrated |
| `MEDIA_ATTACHMENT_LIFETIME_SECONDS` | 86,400 | Time from reservation to message publication, with no renewal |
| `MEDIA_ATTACHMENT_DEVICE_UPLOADS` | 2 | Pending and uploading reservations per device across groups |
| `MEDIA_ATTACHMENT_CHUNK_BYTES` | 8,388,608 | Plaintext per chunk, configurable from 5 to 32 MiB |
| `MEDIA_ATTACHMENT_ACCOUNT_STORAGE_BYTES` | 50,000,000,000 | Total reserved and committed ciphertext per uploading account across groups |
| `MEDIA_ATTACHMENT_ACCOUNT_PENDING_BYTES` | 12,000,000,000 | Uncommitted ciphertext per account, including objects awaiting cleanup |
| `MEDIA_ATTACHMENT_ACCOUNT_PENDING_COUNT` | 20 | Uncommitted reservations per account, including rows awaiting cleanup |
| `MEDIA_ATTACHMENT_ACCOUNT_REQUESTS_PER_MINUTE` | 240 | Authorized attachment requests per account per UTC minute across devices and API workers |
| `MEDIA_ATTACHMENT_TRANSFERS_PER_PROCESS` | 8 | Simultaneous part bodies, upload verifications, and downloads per API worker |
| `MEDIA_ATTACHMENT_BODY_TIMEOUT_SECONDS` | 120 | Time to receive a reservation or one upload part |
| `MEDIA_ATTACHMENT_MAX_RANGE_BYTES` | 33,554,432 | Maximum bytes returned by one range request |

### Attachment API

All paths below use the prefix `/api/groups/{group_id}/attachments`. Use an approved browser session cookie. Send the existing `Origin` and `X-Chat-CSRF: 1` headers on mutations. Every request requires current group account membership. Upload status and mutations also require the device that reserved the upload.

| Method and suffix | Request and successful result |
| --- | --- |
| `GET` with empty suffix | `200` with `format_version`, `file_header_bytes`, `chunk_overhead_bytes`, `chunk_bytes`, `max_plaintext_bytes`, `max_message_plaintext_bytes`, `max_per_message`, and `max_range_bytes`. Use the current layout when preparing a new upload. |
| `POST` with empty suffix | A JSON body of at most 4 KiB with `reservation_id` (client-generated UUID), `plaintext_bytes`, `ciphertext_bytes`, `ciphertext_sha256` (64 lowercase hex digits), `format_version`, and `chunk_bytes`. Returns `200` with upload status and a server-generated `attachment_id`. Identical retries on the same device and group return the existing reservation. Changing its metadata returns `409`. |
| `PUT /{attachment_id}/parts/{number}` | One raw `application/octet-stream` part, numbered starting at 1. Returns `200` with `number`, `size_bytes`, and lowercase hex `sha256`. Parts may arrive in any order. An identical retry returns the same receipt. Different bytes for an accepted part number return `409`. |
| `GET /{attachment_id}` | `200` with upload status and the ordered list of acknowledged parts. |
| `POST /{attachment_id}/complete` | Empty body. Returns `200` with upload status after verifying all parts and the stored object's size and SHA-256 digest. Identical retries return the completed status while the upload remains eligible. Missing parts return `409`. A digest mismatch returns `422` and queues the object for cleanup. |
| `DELETE /{attachment_id}` | Empty body. Returns `204` after scheduling cancellation and cleanup, including for already cancelled or deleted uploads. Committed attachments return `409`. |
| `GET /{attachment_id}/content` | `200` for all committed ciphertext or `206` for one `Range: bytes=start-end`, `bytes=start-`, or `bytes=-length` request. End offsets are inclusive. Responses use `application/octet-stream`, `Content-Length`, `Accept-Ranges: bytes`, and private no-store caching. A partial response includes `Content-Range`. Invalid, unsatisfiable, oversized, or multipart ranges return `416` with `Content-Range: bytes */<size>`. |

Upload status includes `attachment_id`, `state`, `expires_at`, nullable `completed_at`, nullable `cleanup_reason`, `plaintext_bytes`, `ciphertext_bytes`, nullable `actual_bytes`, `ciphertext_sha256`, `format_version`, `chunk_bytes`, `part_count`, `first_part_bytes`, `last_part_bytes`, and `parts`. Each item in `parts` has the same fields as a part receipt. The API returns `401` for invalid sessions, `403` for missing approval or group membership, `404` for invisible or unrelated attachments, `408` for body timeouts, `410` for cancelled or expired uploads, `413` for oversized bodies or plaintext, `415` for unsupported body media types or encodings, `422` for invalid metadata or incorrect part sizes, `429` for limits, and `503` for temporary storage or database failures or disabled storage. After a temporary failure, query status and retry using the same IDs and bytes.

### Ciphertext layout and later milestones

Version 1 reserves 32 bytes for a single file header and 20 bytes per chunk for framing and the authentication tag. Split plaintext into `ceil(plaintext_bytes / chunk_bytes)` nonempty chunks. Ciphertext length equals plaintext length plus the 32-byte header and 20 bytes per chunk. Part 1 includes the header. Each other part contains just its framed ciphertext chunk. Full intermediate parts have `chunk_bytes + 20` bytes and the first and final part sizes are returned in the reservation. With the default chunk size, exactly 5,000,000,000 plaintext bytes correspond to 597 parts and 5,000,011,972 ciphertext bytes. The server hashes the concatenated wire bytes in part order. The layout satisfies the S3 nonfinal part minimum and part-count limit. [S3 multipart limits](https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html)

The [version 1 attachment format](SecurityPY/ATTACHMENT_FORMAT.md) defines interoperable client encryption, authenticated metadata, and retry behavior. Clients discover the layout and stage the ciphertext before reservation. The sender-generated reservation UUID identifies the attachment cryptographically, and the server-generated UUID locates the ciphertext. Original filenames, media types, captions, and attachment keys belong in encrypted client data. Reservation retries keep the original stored layout if deployment settings later change.

Migration `0016_media_attachments` adds attachment, part, message-link, recipient, and request-rate tables after `0015_approved_login_history`. It preserves existing message rows. Uploads move from `pending` to `uploading` on multipart initiation, then to `uploaded` after verification. Uploaded objects remain private and uncommitted until message publication. The server exposes no commit endpoint in this milestone.

Message publication must lock each attachment row with `SELECT FOR UPDATE` in a consistent order and recheck that it is uploaded, unexpired, owned by the publishing device, and in the message's group. Check the configured count and combined plaintext limits. In the same transaction as the archived message, insert its ordered `MessageAttachment` links, record `AttachmentRecipient` grants for the accounts authorized for that message, and mark the attachments `committed`. Record recipients at publication time from the message's authorized roster. Downloads require both a recorded grant and current group membership. Newly joined accounts receive no retroactive grant. A currently authorized account can use an approved replacement device to download older ciphertext. A removed account loses server access even if its recipient record remains. Authorization is checked on each download request.

### Attachment cleanup

Schedule the following command every few minutes in each deployment with media storage. The API service environment supplies the database and Garage configuration. Skip scheduling for deployments with media disabled.

```sh
docker compose exec -T api python -m Server.tools.cleanup_attachments --batch-size 100
```

Each invocation claims a bounded batch of cancelled or expired uncommitted uploads in PostgreSQL and moves them to `cleanup_pending`. Cleanup aborts multipart sessions for the recorded key and checks object ownership before deleting ciphertext. It marks successful rows `deleted` and clears their part records. A failed storage operation remains queued for another attempt after five minutes. Cleanup also allows a short settling period after an ambiguous multipart initiation or completion so it can recover storage writes whose replies were lost. The command exits nonzero if it encounters a failure. PostgreSQL row locks coordinate cleanup with uploads and publication. Retained reservation records preserve idempotency for late retries.

A bucket administrator can add an optional `AbortIncompleteMultipartUpload` lifecycle rule scoped to `attachments/` with a duration longer than the configured upload lifetime. This also covers an initiation that reaches Garage after its API process or database connection is gone. Keep object expiration out of that rule to preserve committed ciphertext. The scheduled database-driven command handles completed, uncommitted objects. [Garage lifecycle support](https://github.com/deuxfleurs-org/garage/blob/main-v2/doc/book/reference-manual/s3-compatibility.md)

### Attachment tests

```sh
python -m pytest -q Server/tests/test_attachment_configuration.py Server/tests/test_media_storage.py
RUN_POSTGRES_TESTS=1 SERVER_MIGRATION_TEST_URL='postgresql+psycopg://USER:PASSWORD@HOST:PORT/chat_demo_migration_test' \
  python -m pytest -q Server/tests/test_attachments.py Server/tests/test_database_models.py Server/tests/test_registration_and_invitation_migration.py
python -m pytest -q --no-showlocals Server/tests/media_server_integration.py
```

The PostgreSQL URL must point to a disposable database named `chat_demo_migration_test`. Tests create and remove isolated schemas. Ordinary tests use synthetic ciphertext and simulate the 5 GB size boundary. The live suite reads the five storage settings from `.env` with exported variables taking precedence, verifies the development bucket label before contacting Garage, and uses only generated test keys for binary and multipart transfers, range reads, and cleanup.

`python run_all_tests.py` includes the offline attachment and PostgreSQL tests. `python run_all_tests.py --with-media-server` also runs the live Garage suite, which fails on missing settings, inaccessible storage, or failed assertions.

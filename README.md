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

After installing the test dependencies above, run the offline and live suites independently with these commands.

```sh
python -m pytest -q Server/tests/test_media_storage.py
python -m pytest -q --no-showlocals Server/tests/media_server_integration.py
```

The live suite reads the five media settings from `.env`. Exported variables override individual values. To run it alongside the full test suite, use `python run_all_tests.py --with-media-server`. The default runner includes the offline tests and reports the live suite as skipped. With live testing enabled, missing or invalid settings, inaccessible storage, or any test failure makes the runner exit nonzero. The backend and offline tests can run without Garage, and the storage client uses bounded timeouts and retries when called.

The live suite writes a small synthetic binary object at `integration-tests/<random-uuid>/test.bin`, checks that anonymous access is denied, and verifies deletion. Fixture cleanup runs after assertion failures and only deletes the generated object if its contents match this run’s payload. Cleanup failures report the temporary key.

#!/usr/bin/env python3
"""Install test dependencies, then run the Python and web checks."""

import argparse
import os
import re
import subprocess
import sys
from codecs import IncrementalDecoder, getincrementaldecoder
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from locale import getpreferredencoding
from pathlib import Path
from secrets import token_hex
from shutil import which
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from traceback import format_exc
from typing import BinaryIO, TextIO
from uuid import uuid4


ROOT = Path(__file__).resolve().parent
PYTEST = (sys.executable, "-m", "pytest", "-q", "-ra")
MEDIA_OFFLINE_SUITES = ("Server/tests/test_media_storage.py", "Server/tests/test_attachment_configuration.py")
DATABASE_SUITES = ("Server/tests", *(f"--ignore={suite}" for suite in MEDIA_OFFLINE_SUITES))
BROWSER_INTEGRATION_SUITE = (sys.executable, "-m", "BrowserClient.tests.serve_auth")


NPM = "npm availability"
PYTHON_DEPS = "Python test dependency installation"
NPM_PACKAGES = ("SecurityTS", "BrowserClient")
NPM_DEPS = tuple(f"{name} dependency installation" for name in NPM_PACKAGES)
CHROMIUM = "Configured Chromium executable"
PLAYWRIGHT = "Playwright Chromium installation"
PYTHON_SYNTAX = "Backend, security and project script syntax"
MEDIA_OFFLINE = "Offline media storage tests"
LOCAL_CA = "Local Caddy CA retrieval tests"
MEDIA_LIVE = "Media server integration tests"
MEDIA_BROWSER = "BrowserClient integration with development Garage"
SECURITY_PY = "SecurityPY tests"
COMPOSE_VERSION = "Docker Compose version"
POSTGRES_START = "PostgreSQL Compose startup"
POSTGRES_PORT = "PostgreSQL published port"
POSTGRES_CREATE = "PostgreSQL migration database creation"
POSTGRES = "Server tests with PostgreSQL"
POSTGRES_CLEANUP = "PostgreSQL Compose cleanup"
POSTGRES_FALLBACK = "Server tests without PostgreSQL"
VOICE_COMPOSE = "Compose configuration with voice relay"
VOICE_TURN = "Isolated coturn protocol and relay tests"
VOICE_RESET = "Isolated voice reset and restart over HTTPS"
VOICE_BROWSER = "BrowserClient group audio over HTTPS with PostgreSQL and coturn"
HTTPS = "BrowserClient integration over HTTPS with PostgreSQL"
BASEDPYRIGHT = "repository-wide BasedPyright"
WEB_CHECKS = (
    ("BrowserClient production browser tests", ("test",), "BrowserClient"),
    ("BrowserClient TypeScript", ("run", "typecheck"), "BrowserClient"),
    ("SecurityTS tests", ("test",), "SecurityTS"),
    ("SecurityTS Python interoperability", ("run", "test:interop"), "SecurityTS"),
    ("SecurityTS TypeScript", ("run", "typecheck"), "SecurityTS"),
    ("SecurityTS browser TypeScript", ("run", "typecheck:browser"), "SecurityTS"),
)
CHECKS = (
    NPM, PYTHON_DEPS, *NPM_DEPS, CHROMIUM, PLAYWRIGHT, PYTHON_SYNTAX, LOCAL_CA, MEDIA_OFFLINE, MEDIA_LIVE, MEDIA_BROWSER,
    SECURITY_PY, COMPOSE_VERSION, POSTGRES_START,
    POSTGRES_PORT, POSTGRES_CREATE, POSTGRES, POSTGRES_CLEANUP, POSTGRES_FALLBACK,
    VOICE_COMPOSE, VOICE_TURN, VOICE_RESET, HTTPS, VOICE_BROWSER,
    *(label for label, _, _ in WEB_CHECKS), BASEDPYRIGHT,
)
WARNING = re.compile(
    r"""\b(?:WARN(?:ING)?|\w+Warning)\s*[:\[]|\blevel=warn(?:ing)?\b
        |^\s*(?:npm[ ]warn\b|warn\s|deprecation:|beware:)""",
    re.IGNORECASE | re.VERBOSE,
)
ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def warnings_in(output: str) -> str:
    warnings: list[str] = []
    in_warning = False
    in_pytest_section = False
    for line in ANSI_ESCAPE.sub("", output).splitlines():
        if line.startswith("="):
            in_pytest_section = " warnings summary " in line
        if in_pytest_section or WARNING.search(line):
            in_warning = True
        elif not line.startswith((" ", "\t")) or not line.strip():
            in_warning = False
        if in_warning:
            warnings.append(line)
        if line.startswith("-- Docs:"):
            in_pytest_section = False
    return "\n".join(warnings)


@dataclass
class Result:
    status: str
    detail: str = ""
    stdout: str = ""
    stderr: str = ""


class Report:
    def __init__(self) -> None:
        self.results: dict[str, Result] = {}
        self.runner_error: str = ""

    def block_remaining(self, reason: str, *, except_checks: Sequence[str] = ()) -> None:
        for label in CHECKS:
            if label not in except_checks:
                _ = self.results.setdefault(label, Result("blocked", reason))

    def print(self) -> None:
        print("\nTest run summary", flush=True)
        for label in CHECKS:
            result = self.results.get(label, Result("skipped"))
            detail = f" — {result.detail}" if result.detail else ""
            print(f"{result.status.upper()}: {label}{detail}")
            for stream, output in (("stdout", result.stdout), ("stderr", result.stderr)):
                if result.status == "passed":
                    heading = f"  Warnings ({stream})"
                else:
                    heading = f"  {stream}"
                if output.strip():
                    print(heading)
                    print(output, end="" if output.endswith("\n") else "\n")
        if self.runner_error:
            print("FAILED: Test runner")
            print(self.runner_error, end="")
        _ = sys.stdout.flush()


def relay(reader: BinaryIO, writer: TextIO, decoder: IncrementalDecoder, chunks: list[str], *,
          final: bool = False) -> bool:
    data = reader.read() if final else reader.read(65536)
    message = decoder.decode(data, final=final)
    if message:
        chunks.append(message)
        _ = writer.write(message)
        writer.flush()
    return bool(data)


def stream_command(
    command: Sequence[str], env: Mapping[str, str], output: Result, *, cwd: Path, timeout: int | None = None,
) -> int:
    # Separate files let us relay both streams without waiting for inherited pipes to close after a timeout.
    with TemporaryDirectory(prefix="test-runner-output-") as directory:
        stdout = Path(directory) / "stdout"
        stderr = Path(directory) / "stderr"
        with (
            stdout.open("wb") as out, stderr.open("wb") as err,
            stdout.open("rb") as out_reader, stderr.open("rb") as err_reader,
        ):
            # Match subprocess text mode for Compose output. Relay carriage returns for live progress.
            decoder = getincrementaldecoder(getpreferredencoding(False))
            out_decoder, err_decoder = decoder("replace"), decoder("replace")
            stdout_chunks: list[str] = []
            stderr_chunks: list[str] = []
            with subprocess.Popen(command, cwd=cwd, env=env, stdout=out, stderr=err) as process:
                started = monotonic()
                try:
                    while (status := process.poll()) is None:
                        if timeout is not None and monotonic() - started >= timeout:
                            process.kill()
                            _ = process.wait()
                            raise subprocess.TimeoutExpired(command, timeout)
                        out_ready = relay(out_reader, sys.stdout, out_decoder, stdout_chunks)
                        err_ready = relay(err_reader, sys.stderr, err_decoder, stderr_chunks)
                        if not (out_ready or err_ready):
                            sleep(0.05)
                    return status
                finally:
                    _ = relay(out_reader, sys.stdout, out_decoder, stdout_chunks, final=True)
                    _ = relay(err_reader, sys.stderr, err_decoder, stderr_chunks, final=True)
                    output.stdout = "".join(stdout_chunks)
                    output.stderr = "".join(stderr_chunks)


def run_command(
    label: str, command: Sequence[str], env: Mapping[str, str], report: Report | None, *,
    cwd: Path, timeout: int | None = None,
) -> Result:
    print(f"Running {label}", flush=True)
    result = Result("failed")
    if report is not None:
        report.results[label] = result
    try:
        status = stream_command(command, env, result, cwd=cwd, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired, KeyboardInterrupt) as error:
        result.detail = f"{type(error).__name__}: {error}" if str(error) else type(error).__name__
        print(f"{label}: {result.detail}", file=sys.stderr, flush=True)
        raise
    if status:
        result.detail = f"exit code {status}"
        print(f"{label} exited with status {status}.", file=sys.stderr, flush=True)
        raise subprocess.CalledProcessError(status, command, output=result.stdout, stderr=result.stderr)
    result.status = "passed"
    if report is not None:
        report.results[label] = Result("passed", stdout=warnings_in(result.stdout), stderr=warnings_in(result.stderr))
    return result


def check(
    label: str, command: Sequence[str], env: Mapping[str, str], report: Report, *,
    cwd: Path = ROOT, timeout: int | None = None,
) -> bool:
    try:
        _ = run_command(label, command, env, report, cwd=cwd, timeout=timeout)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False
    return True


def compose(
    command: Sequence[str], env: Mapping[str, str], *, capture: bool = False, timeout: int = 30,
    label: str = "Docker Compose", report: Report | None = None,
) -> str:
    result = run_command(label, command, env, report, cwd=ROOT, timeout=timeout)
    return result.stdout.replace("\r\n", "\n").replace("\r", "\n").strip() if capture else ""


def run_database_suites(env: Mapping[str, str], report: Report) -> bool:
    project = f"group-chat-tests-{uuid4().hex}"
    # An explicit env file and Compose project keep the local deployment's configuration out of this run.
    docker_env = dict(env, POSTGRES_PASSWORD=token_hex(24), CHAT_APP_PASSWORD=token_hex(24),
                      COMPOSE_PROJECT_NAME=project)
    with TemporaryDirectory(prefix="group-chat-tests-") as directory:
        env_file = Path(directory) / "test.env"
        _ = env_file.write_text("", encoding="utf-8")
        override = Path(directory) / "ports.yaml"
        _ = override.write_text('services:\n  db:\n    ports: ["127.0.0.1::5432"]\n', encoding="utf-8")
        command = [
            "docker", "compose", "--project-directory", str(ROOT), "--env-file", str(env_file),
            "--project-name", project, "-f", str(ROOT / "compose.yaml"), "-f", str(override),
        ]

        started = False
        cleaned = True
        passed = False
        setup_failure = ""
        try:
            _ = compose(["docker", "compose", "version"], docker_env, label=COMPOSE_VERSION, report=report)
            print(f"Starting PostgreSQL for integration suites in {project}", flush=True)
            started = True
            _ = compose([*command, "up", "-d", "--wait", "--wait-timeout", "90", "db"], docker_env,
                        timeout=180, label=POSTGRES_START, report=report)
            address = compose([*command, "port", "db", "5432"], docker_env,
                              capture=True, label=POSTGRES_PORT, report=report)
            host, _, port = address.rpartition(":")
            if host != "127.0.0.1" or not port.isdecimal():
                raise ValueError(f"Docker did not publish a loopback port for the test database: {address!r}")
            _ = compose([
                *command, "exec", "-T", "--user", "postgres", "db", "psql", "-U", "postgres", "-d", "postgres",
                "-v", "ON_ERROR_STOP=1", "-c",
                "CREATE DATABASE chat_demo_migration_test OWNER chat_demo_app TEMPLATE template0",
            ], docker_env, label=POSTGRES_CREATE, report=report)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError) as error:
            setup_failure = next(reversed(report.results))
            if isinstance(error, ValueError):
                result = report.results[setup_failure]
                result.status = "failed"
                result.detail = f"ValueError: {error}"
            for label in (POSTGRES_START, POSTGRES_PORT, POSTGRES_CREATE, POSTGRES):
                _ = report.results.setdefault(label, Result("blocked", f"{setup_failure} failed"))
            print(
                "BLOCKED: Server PostgreSQL tests require Docker Compose and a ready database. "
                + f"Check `docker compose version` and `docker info`, then rerun `python run_all_tests.py`. {error}",
                file=sys.stderr, flush=True,
            )
        else:
            app_url = f"postgresql+psycopg://chat_demo_app:{docker_env['CHAT_APP_PASSWORD']}@{address}"
            live_env = dict(env, RUN_POSTGRES_TESTS="1", SERVER_DATABASE_URL=f"{app_url}/chat_demo",
                            SERVER_MIGRATION_TEST_URL=f"{app_url}/chat_demo_migration_test")
            passed = check(POSTGRES, [*PYTEST, *DATABASE_SUITES], live_env, report)
        finally:
            if started:
                try:
                    _ = compose([*command, "down", "--volumes"], docker_env, timeout=60,
                                label=POSTGRES_CLEANUP, report=report)
                except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                    print(f"Cleanup failed for the test project {project}: {error}", file=sys.stderr, flush=True)
                    cleaned = False
                    original = setup_failure or (POSTGRES if not passed else "")
                    if original:
                        report.results[POSTGRES_CLEANUP].detail += f" (after failure in {original})"
        if setup_failure:
            _ = check(POSTGRES_FALLBACK, [*PYTEST, *DATABASE_SUITES], env, report)
        else:
            report.results[POSTGRES_FALLBACK] = Result("skipped", "PostgreSQL setup succeeded")
        return passed and cleaned


def install_web_test_dependencies(npm: str, env: Mapping[str, str], report: Report, *, with_browser_deps: bool) -> bool:
    # BrowserClient references SecurityTS as a local npm package.
    for name, label in zip(NPM_PACKAGES, NPM_DEPS, strict=True):
        if not check(label, (npm, "ci"), env, report, cwd=ROOT / name):
            return False

    chromium = env.get("BROWSER_CLIENT_CHROMIUM_PATH")
    if chromium:
        report.results[PLAYWRIGHT] = Result("skipped", "using BROWSER_CLIENT_CHROMIUM_PATH")
        if not Path(chromium).is_absolute() or which(chromium) is None:
            message = "BROWSER_CLIENT_CHROMIUM_PATH must point to an executable Chromium binary."
            report.results[CHROMIUM] = Result("failed", message)
            print(message, file=sys.stderr)
            return False
        report.results[CHROMIUM] = Result("passed", chromium)
        return True

    report.results[CHROMIUM] = Result("skipped", "BROWSER_CLIENT_CHROMIUM_PATH is unset")
    playwright = [npm, "exec", "--", "playwright", "install"]
    if with_browser_deps:
        playwright.append("--with-deps")
    return check(PLAYWRIGHT, [*playwright, "chromium"], env, report,
                 cwd=ROOT / "BrowserClient")


def run_web_suites(npm: str, env: Mapping[str, str], report: Report) -> bool:
    web_env = dict(env, SECURITY_INTEROP_PYTHON=sys.executable)
    results = [check(label, (npm, *args), web_env, report, cwd=ROOT / directory)
               for label, args, directory in WEB_CHECKS]
    return all(results)


class Options(argparse.Namespace):
    with_browser_deps: bool = False
    with_media_server: bool = False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    _ = parser.add_argument(
        "--with-browser-deps", action="store_true",
        help="Ask Playwright to also install Chromium system libraries on supported platforms.",
    )
    _ = parser.add_argument(
        "--with-media-server", action="store_true",
        help="Run live Garage tests against the configured development or testing bucket.",
    )
    options = Options()
    _ = parser.parse_args(namespace=options)
    report = Report()
    try:
        return run_tests(options, report)
    except KeyboardInterrupt:
        report.block_remaining("run interrupted")
        raise
    except Exception:
        report.block_remaining("runner raised an exception")
        report.runner_error = format_exc()
        raise
    finally:
        report.print()


def run_tests(options: Options, report: Report) -> int:
    if not options.with_media_server:
        report.results[MEDIA_LIVE] = Result("skipped", "enable with --with-media-server")
        report.results[MEDIA_BROWSER] = Result("skipped", "enable with --with-media-server")

    media_env = {name: value for name, value in os.environ.items() if name.startswith("MEDIA_STORAGE_")}
    env = {name: value for name, value in os.environ.items()
           if name not in media_env and not name.startswith(("MEDIA_ATTACHMENT_", "TURN_", "VOICE_", "COMPOSE_PROFILES"))}
    env["RUN_POSTGRES_TESTS"] = "0"
    _ = env.setdefault("PYTHONUNBUFFERED", "1")
    for key in ("SERVER_DATABASE_URL", "SERVER_MIGRATION_TEST_URL", "SERVER_PUBLIC_SIGNUP_ENABLED",
                "SERVER_BROWSER_ORIGIN", "SERVER_BROWSER_SESSION_SECONDS"):
        _ = env.pop(key, None)
    if not check(PYTHON_DEPS, (
        sys.executable, "-m", "pip", "install", "-r", "Server/requirements-dev.txt", "basedpyright",
    ), env, report):
        print("Use a Python virtual environment with pip, then rerun this command.", file=sys.stderr)
        report.block_remaining(f"{PYTHON_DEPS} failed", except_checks=(POSTGRES_CLEANUP, POSTGRES_FALLBACK))
        return 1

    results = [
        check(PYTHON_SYNTAX, (sys.executable, "-m", "compileall", "-q", "Server", "SecurityPY", "SecurityTS/tests",
                              "BrowserClient/tests", "run_all_tests.py", "reset_project.py"), env, report),
        check(LOCAL_CA, [*PYTEST, "tests/test_get_ca_certificate.py"], env, report),
        check(MEDIA_OFFLINE, [*PYTEST, *MEDIA_OFFLINE_SUITES], env, report),
    ]
    if options.with_media_server:
        results.append(check(
            MEDIA_LIVE, [*PYTEST, "--no-showlocals", "Server/tests/media_server_integration.py"],
            dict(env, **media_env), report, timeout=120,
        ))

    npm = which("npm.cmd" if os.name == "nt" else "npm")
    if npm is None:
        message = "Install Node.js and npm, then rerun this command."
        report.results[NPM] = Result("failed", message)
        report.block_remaining(f"{NPM} failed", except_checks=(POSTGRES_CLEANUP, POSTGRES_FALLBACK))
        print(message, file=sys.stderr)
        return 1
    report.results[NPM] = Result("passed", npm)

    if not install_web_test_dependencies(npm, env, report, with_browser_deps=options.with_browser_deps):
        failed = next(reversed(report.results))
        report.block_remaining(f"{failed} failed", except_checks=(POSTGRES_CLEANUP, POSTGRES_FALLBACK))
        return 1
    if options.with_media_server:
        results.append(check(MEDIA_BROWSER, (*BROWSER_INTEGRATION_SUITE, "--live-media"), dict(env, **media_env), report))
    results.extend([
        check(SECURITY_PY, [*PYTEST, "SecurityPY/tests"], env, report),
        run_database_suites(env, report),
        check(VOICE_COMPOSE, ("docker", "compose", "--env-file", ".env.example", "--profile", "voice",
                              "config", "--quiet"), env, report),
        check(VOICE_TURN, [*PYTEST, "--no-showlocals", "Server/tests/turn_integration.py"], env, report),
        check(VOICE_RESET, [*PYTEST, "--no-showlocals", "Server/tests/reset_integration.py"], env, report),
        check(HTTPS, BROWSER_INTEGRATION_SUITE, env, report),
        check(VOICE_BROWSER, (sys.executable, "-m", "BrowserClient.tests.serve_voice"), env, report),
        run_web_suites(npm, env, report),
        check(BASEDPYRIGHT, [sys.executable, "-m", "basedpyright", "--pythonpath", sys.executable], env, report),
    ])
    return 0 if all(results) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None

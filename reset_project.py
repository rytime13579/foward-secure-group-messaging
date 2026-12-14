#!/usr/bin/env python3
"""Reset this project's Docker Compose data."""

import argparse
from pathlib import Path
import shlex
import subprocess
import sys


class ResetOptions(argparse.Namespace):
    yes: bool = False
    restart: bool = False


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Remove the Compose stack and its volumes, including all PostgreSQL "
            "data and Caddy certificates. Preview the commands by default."
        ),
        epilog=(
            "For a clean browser session, clear the app's site data in each "
            "browser profile. For local HTTPS, export and trust the new Caddy "
            "root certificate after starting the stack."
        ),
    )
    _ = parser.add_argument("--yes", action="store_true", help="Permanently delete the data")
    _ = parser.add_argument("--restart", action="store_true", help="Build and start after deletion")
    args = parser.parse_args(namespace=ResetOptions())

    root = Path(__file__).resolve().parent
    compose = ["docker", "compose", "--project-directory", str(root), "-f", str(root / "compose.yaml")]
    commands = [compose + ["down", "--volumes", "--remove-orphans"]]
    if args.restart:
        commands.append(compose + ["up", "--build", "-d", "--wait"])

    if not args.yes:
        print("Preview. Pass --yes to execute these commands:")
        for command in commands:
            print(shlex.join(command))
        return 0

    for command in commands:
        try:
            _ = subprocess.run(command, cwd=root, check=True)
        except FileNotFoundError:
            print("Docker was not found on PATH.", file=sys.stderr)
            return 1
        except subprocess.CalledProcessError as error:
            print(f"Docker Compose failed: {shlex.join(command)}", file=sys.stderr)
            return error.returncode if error.returncode > 0 else 1

    print("Docker data reset complete.")
    print(parser.epilog)
    return 0


if __name__ == "__main__":
    sys.exit(main())

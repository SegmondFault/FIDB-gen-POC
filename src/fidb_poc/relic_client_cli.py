"""FIDB-gen entry point for the standalone RELIClient executable."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Sequence


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fidb-poc relic",
        description=(
            "Run RELIClient with this FIDB-gen checkout's publication-ledger "
            "provider. Remaining arguments are RELIClient commands."
        ),
    )
    parser.add_argument("--project-root", type=Path, default=Path.cwd())
    parser.add_argument(
        "--config",
        type=Path,
        help="RELIClient TOML (default: PROJECT/relic-client.toml)",
    )
    parser.add_argument(
        "--client",
        help="RELIClient executable (default: RELIC_CLIENT_BIN or PATH)",
    )
    parser.add_argument("client_arguments", nargs=argparse.REMAINDER)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    project_root = arguments.project_root.expanduser().resolve()
    if not project_root.is_dir():
        print(
            f"error: project root is not a directory: {project_root}", file=sys.stderr
        )
        return 2
    config = (arguments.config or project_root / "relic-client.toml").expanduser()
    if not config.is_absolute():
        config = project_root / config
    config = config.resolve()
    if not config.is_file():
        print(
            f"error: RELIClient config does not exist: {config}\n"
            f"copy {project_root / 'relic-client.toml.example'} and edit its server URL",
            file=sys.stderr,
        )
        return 2
    executable = arguments.client or os.environ.get("RELIC_CLIENT_BIN")
    if executable is None:
        executable = shutil.which("relic-client")
    if executable is None:
        print(
            "error: relic-client was not found; install it or set RELIC_CLIENT_BIN",
            file=sys.stderr,
        )
        return 2
    if not arguments.client_arguments:
        print(
            "error: name a RELIClient command such as status or sync", file=sys.stderr
        )
        return 2
    try:
        completed = subprocess.run(
            [executable, "--config", str(config), *arguments.client_arguments],
            cwd=project_root,
            check=False,
        )
        return completed.returncode
    except OSError as error:
        print(f"error: could not run RELIClient: {error}", file=sys.stderr)
        return 1

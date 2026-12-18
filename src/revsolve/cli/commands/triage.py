"""``revsolve triage`` command."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from revsolve.bootstrap import build_orchestrator
from revsolve.cli.render import (
    notify_saved,
    print_json_report,
    render_error,
    render_triage,
)
from revsolve.core.config import AppConfig
from revsolve.core.errors import RevSolveError
from revsolve.reporting.json import write_json_report


def triage_command(
    path: Annotated[
        Path,
        typer.Argument(metavar="FILE", help="Local file to triage without executing it."),
    ],
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable JSON on stdout.")
    ] = False,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Also write the JSON report to this path."),
    ] = None,
) -> None:
    """Identify a binary, extract metadata, and compute its SHA-256 fingerprint."""

    try:
        config = AppConfig.from_env()
        report = build_orchestrator(config).triage(path)
        if output is not None:
            write_json_report(report, output)
    except RevSolveError as exc:
        render_error(exc, json_output=json_output)

    if json_output:
        print_json_report(report)
    else:
        render_triage(report)
        if output is not None:
            notify_saved(output)

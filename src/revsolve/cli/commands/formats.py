"""Format listing and detection command implementations."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from revsolve.bootstrap import build_orchestrator
from revsolve.cli.render import (
    notify_saved,
    print_json_report,
    render_detection,
    render_error,
    render_formats_list,
)
from revsolve.core.config import AppConfig
from revsolve.core.errors import RevSolveError
from revsolve.reporting.json import write_json_report

formats_app = typer.Typer(
    help="List supported formats and detect a file format from signature bytes.",
    no_args_is_help=True,
)


@formats_app.command("list")
def list_formats(
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable JSON on stdout.")
    ] = False,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Also write the JSON report to this path."),
    ] = None,
) -> None:
    """List recognition and parsing support for each known format."""

    try:
        config = AppConfig.from_env()
        report = build_orchestrator(config).formats_list()
        if output is not None:
            write_json_report(report, output)
    except RevSolveError as exc:
        render_error(exc, json_output=json_output)

    if json_output:
        print_json_report(report)
    else:
        render_formats_list(report)
        if output is not None:
            notify_saved(output)


@formats_app.command("detect")
def detect(
    path: Annotated[
        Path,
        typer.Argument(metavar="FILE", help="File to identify from its header signature."),
    ],
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable JSON on stdout.")
    ] = False,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Also write the JSON report to this path."),
    ] = None,
) -> None:
    """Identify a file format using magic bytes only (no parsing or execution)."""

    try:
        config = AppConfig.from_env()
        report = build_orchestrator(config).detection_report(path)
        if output is not None:
            write_json_report(report, output)
    except RevSolveError as exc:
        render_error(exc, json_output=json_output)

    if json_output:
        print_json_report(report)
    else:
        render_detection(report)
        if output is not None:
            notify_saved(output)

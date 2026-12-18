"""``revsolve doctor`` command."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from revsolve.bootstrap import build_orchestrator
from revsolve.cli.render import (
    notify_saved,
    print_json_report,
    render_doctor,
    render_error,
)
from revsolve.core.config import AppConfig
from revsolve.core.errors import RevSolveError
from revsolve.reporting.json import write_json_report


def doctor_command(
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable JSON on stdout.")
    ] = False,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Also write the JSON report to this path."),
    ] = None,
) -> None:
    """Diagnose dependencies, external tools, and engine capabilities."""

    try:
        config = AppConfig.from_env()
        report = build_orchestrator(config).doctor()
        if output is not None:
            write_json_report(report, output)
    except RevSolveError as exc:
        render_error(exc, json_output=json_output)

    if json_output:
        print_json_report(report)
    else:
        render_doctor(report)
        if output is not None:
            notify_saved(output)

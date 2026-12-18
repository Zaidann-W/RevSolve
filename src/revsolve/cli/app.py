"""Typer application and command registration."""

from __future__ import annotations

from typing import Annotated

import typer

from revsolve import __version__
from revsolve.cli.commands.doctor import doctor_command
from revsolve.cli.commands.formats import detect, formats_app, list_formats
from revsolve.cli.commands.triage import triage_command
from revsolve.core.config import configure_logging

app = typer.Typer(
    name="revsolve",
    help=(
        "RevSolve - universal reverse engineering and CTF binary triage toolkit.\n\n"
        "v0.1 implements passive format identification, ELF/PE/Mach-O metadata extraction, "
        "capability diagnostics, and structured JSON reports. Analyzed binaries are never "
        "executed."
    ),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
app.add_typer(formats_app, name="formats", hidden=True)
app.command("list", help="List recognized formats and their v0.1 support.")(list_formats)
app.command("detect", help="Identify a file format from its header signature.")(detect)
app.command("triage", help="Identify a file and extract metadata without executing it.")(
    triage_command
)
app.command("doctor", help="Diagnose dependencies, external tools, and engine capabilities.")(
    doctor_command
)


def _version_callback(value: bool | None) -> None:
    if value:
        typer.echo(f"RevSolve {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    ctx: typer.Context,
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the RevSolve version and exit.",
        ),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Enable debug logging on stderr."),
    ] = False,
) -> None:
    """RevSolve global options."""

    del ctx
    configure_logging("DEBUG" if verbose else None)

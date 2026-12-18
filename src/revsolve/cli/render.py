"""Rich terminal presentation for RevSolve commands."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import NoReturn

import typer
from pydantic import BaseModel
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from revsolve import __version__
from revsolve.core.capabilities import engine_display_name
from revsolve.core.errors import RevSolveError
from revsolve.core.models import (
    BinaryArtifact,
    DetectionReport,
    DoctorReport,
    EngineCapability,
    FormatInfo,
    FormatsListReport,
    ParserStatus,
    SupportLevel,
    TriageReport,
)
from revsolve.reporting.json import to_json_text

_METADATA_LABELS: dict[str, str] = {
    "byte_entropy": "Byte entropy (bits/byte)",
    "elf_class": "ELF class",
    "os_abi": "OS/ABI",
    "entrypoint": "Entry point",
    "is_pie": "PIE",
    "section_count": "Sections",
    "segment_count": "Segments",
    "imported_function_count": "Imported functions",
    "exported_function_count": "Exported functions",
    "libraries": "Libraries",
    "interpreter": "Interpreter",
    "pe_type": "PE type",
    "machine_type": "Machine type",
    "subsystem": "Subsystem",
    "entrypoint_rva": "Entry point RVA",
    "image_base": "Image base",
    "import_count": "Imports",
    "export_count": "Exports",
    "is_dll": "DLL",
    "imported_libraries": "Imported libraries",
    "has_resources": "Has resources",
    "has_signatures": "Has signatures",
    "has_tls": "Has TLS",
    "has_relocations": "Has relocations",
    "cpu_type": "CPU type",
    "file_type": "Mach-O file type",
    "dylib_count": "Dynamic libraries",
    "slice_count": "Slice count",
    "slices": "Slices",
}

_STATUS_STYLES: dict[ParserStatus, str] = {
    ParserStatus.PARSED: "green",
    ParserStatus.PARTIAL: "yellow",
    ParserStatus.FAILED: "red",
    ParserStatus.UNSUPPORTED: "yellow",
    ParserStatus.UNAVAILABLE: "yellow",
    ParserStatus.SKIPPED: "yellow",
}


def render_error(exc: RevSolveError, *, json_output: bool) -> NoReturn:
    if json_output:
        payload = {
            "error": {
                "type": type(exc).__name__,
                "message": exc.message,
                "hint": exc.hint,
            }
        }
        sys.stderr.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        console = Console(stderr=True, highlight=False)
        body = escape(exc.message)
        if exc.hint:
            body += "\n\n" + escape(exc.hint)
        console.print(Panel(body, title="Error", title_align="left", border_style="red"))
    raise typer.Exit(code=exc.exit_code)


def print_json_report(report: BaseModel) -> None:
    sys.stdout.write(to_json_text(report))


def notify_saved(path: Path) -> None:
    Console(highlight=False).print(f"\n[green]JSON report written to:[/green] {escape(str(path))}")


def render_formats_list(report: FormatsListReport) -> None:
    console = Console(highlight=False)
    _render_banner(console)
    _section(console, "SUPPORTED FORMATS (v0.1)")

    table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan", padding=(0, 1))
    table.add_column("Format", style="bold", no_wrap=True)
    table.add_column("Category", overflow="fold")
    table.add_column("Signature", overflow="fold")
    table.add_column("v0.1 Support", overflow="fold")
    for info in report.formats:
        table.add_row(
            escape(info.display_name),
            escape(info.category.value),
            escape(info.signature),
            _support_text(info, report.lief_available),
        )
    console.print(table)

    if report.lief_available:
        console.print("\n[green]LIEF metadata parser:[/green] available")
    else:
        console.print(
            "\n[yellow]LIEF metadata parser:[/yellow] not installed. "
            "Native formats are identified, but metadata parsing is unavailable."
        )
    console.print(
        "[dim]Identification only means the magic signature is recognized; "
        "the format is not parsed.[/dim]"
    )


def render_detection(report: DetectionReport) -> None:
    console = Console(highlight=False)
    _render_banner(console)
    _section(console, "FORMAT DETECTION")

    detection = report.detection
    table = Table(box=box.SIMPLE_HEAD, show_header=False, padding=(0, 1))
    table.add_column("Field", style="bold cyan", no_wrap=True)
    table.add_column("Value", overflow="fold")
    table.add_row("File", escape(report.file_path))
    table.add_row("Size", _format_size(report.file_size))
    format_style = "green" if detection.recognized else "yellow"
    table.add_row("Format", Text(detection.format.value, style=format_style))
    table.add_row("Confidence", f"{detection.confidence:.2f}")
    table.add_row("Category", escape(report.category.value))
    table.add_row("v0.1 Support", escape(report.support_level.value))
    table.add_row("Parser", escape(report.parser_support))
    console.print(table)

    _section(console, "SIGNATURE EVIDENCE")
    for item in detection.evidence:
        console.print(f"  - {escape(item)}")

    _section(console, "ANALYSIS STATUS")
    if detection.recognized:
        console.print(f"  - Format identification completed ({detection.format.value}).")
    else:
        console.print("  - No known format signature matched.")
    console.print("  - No binary execution performed.")
    console.print("  - No network access performed.")
    console.print(
        f"\nNext: run [bold]revsolve triage {escape(str(report.file_path))}[/bold] "
        "for metadata extraction and JSON export."
    )


def render_triage(report: TriageReport) -> None:
    console = Console(highlight=False)
    _render_banner(console)
    artifact = report.artifact

    _section(console, "BINARY INFORMATION")
    info_table = Table(box=box.SIMPLE_HEAD, show_header=False, padding=(0, 1))
    info_table.add_column("Field", style="bold cyan", no_wrap=True)
    info_table.add_column("Value", overflow="fold")
    info_table.add_row("Name", escape(artifact.file_name))
    info_table.add_row("Path", escape(artifact.file_path))
    info_table.add_row("Size", _format_size(artifact.file_size))
    info_table.add_row("Format", escape(artifact.detected_format.value))
    info_table.add_row("Architecture", escape(artifact.architecture.value))
    if len(artifact.architectures) > 1:
        info_table.add_row(
            "Slices",
            escape(", ".join(arch.value for arch in artifact.architectures)),
        )
    info_table.add_row("Bitness", f"{artifact.bitness}-bit" if artifact.bitness else "Unknown")
    info_table.add_row("Endianness", escape(artifact.endianness.value))
    info_table.add_row("Platform", escape(artifact.platform or "Unknown"))
    info_table.add_row("File type", escape(artifact.file_type or "Unknown"))
    info_table.add_row(
        "Detection confidence",
        f"{artifact.detection_confidence:.2f}",
    )
    console.print(info_table)
    console.print(f"[bold]SHA-256[/bold]       : {artifact.sha256}", soft_wrap=True)

    _section(console, "PARSER STATUS")
    engine_label = (
        f"{engine_display_name(artifact.parser_engine)} {artifact.parser_version}".strip()
        if artifact.parser_engine
        else "None"
    )
    parser_table = Table(box=box.SIMPLE_HEAD, show_header=False, padding=(0, 1))
    parser_table.add_column("Field", style="bold cyan", no_wrap=True)
    parser_table.add_column("Value", overflow="fold")
    parser_table.add_row("Parser engine", escape(engine_label))
    parser_table.add_row(
        "Status",
        Text(artifact.parser_status.value, style=_STATUS_STYLES[artifact.parser_status]),
    )
    parser_table.add_row("Warnings", str(len(artifact.warnings)))
    console.print(parser_table)

    _section(console, "FORMAT METADATA")
    metadata_items = [
        (key, value) for key, value in artifact.metadata.items() if key != "byte_entropy"
    ]
    if "byte_entropy" in artifact.metadata:
        metadata_items.append(("byte_entropy", artifact.metadata["byte_entropy"]))
    if metadata_items:
        meta_table = Table(box=box.SIMPLE_HEAD, show_header=False, padding=(0, 1))
        meta_table.add_column("Field", style="bold cyan", no_wrap=True)
        meta_table.add_column("Value", overflow="fold")
        for key, value in metadata_items:
            meta_table.add_row(
                escape(_METADATA_LABELS.get(key, key.replace("_", " ").capitalize())),
                escape(_format_metadata_value(key, value)),
            )
        console.print(meta_table)
    else:
        console.print("[dim]No format-specific metadata was extracted.[/dim]")

    _section(console, "SIGNATURE EVIDENCE")
    for item in report.detection.evidence:
        console.print(f"  - {escape(item)}")

    _section(console, "ENGINE CAPABILITIES")
    console.print(_engine_capability_table(report.capabilities))

    _section(console, "ANALYSIS STATUS")
    console.print(
        f"  - Format identification completed ({report.detection.confidence:.2f} confidence)."
    )
    console.print(f"  - {escape(_parser_summary(artifact))}")
    console.print("  - Binary execution performed: No.")
    console.print("  - Network access performed: No.")

    if artifact.warnings:
        _section(console, "WARNINGS")
        for warning in artifact.warnings:
            console.print(f"  - [yellow]{escape(warning)}[/yellow]")

    _section(console, "KNOWN LIMITATIONS")
    for limitation in report.limitations:
        console.print(f"  - {escape(limitation)}")

    _section(console, "SUGGESTED NEXT STEPS")
    for index, step in enumerate(report.next_steps, start=1):
        console.print(f"  {index}. {escape(step)}")


def render_doctor(report: DoctorReport) -> None:
    console = Console(highlight=False)
    _render_banner(console)

    _section(console, "ENVIRONMENT")
    env_table = Table(box=box.SIMPLE_HEAD, show_header=False, padding=(0, 1))
    env_table.add_column("Component", style="bold cyan", no_wrap=True)
    env_table.add_column("Value", overflow="fold")
    env_table.add_row("RevSolve", report.revsolve_version)
    env_table.add_row("Python", escape(report.environment.get("python_version", "unknown")))
    env_table.add_row("OS", escape(report.environment.get("os", "unknown")))
    env_table.add_row("Machine", escape(report.environment.get("machine", "unknown")))
    console.print(env_table)

    _section(console, "PYTHON PACKAGES")
    package_table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan", padding=(0, 1))
    package_table.add_column("Package", style="bold")
    package_table.add_column("Installed")
    package_table.add_column("Version")
    package_table.add_column("Required")
    for package in report.packages:
        installed = Text("Yes", style="green") if package.installed else Text("No", style="red")
        package_table.add_row(
            escape(package.name),
            installed,
            escape(package.version or "-"),
            "Yes" if package.required else "Optional",
        )
    console.print(package_table)

    _section(console, "ENGINE CAPABILITIES")
    console.print(_engine_capability_table(report.engines))

    _section(console, "FORMAT SUPPORT")
    lief_available = any(
        engine.engine_name == "lief" and engine.available for engine in report.engines
    )
    format_table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan", padding=(0, 1))
    format_table.add_column("Format", style="bold")
    format_table.add_column("Category")
    format_table.add_column("v0.1 Support")
    format_table.add_column("Parser")
    for info in report.formats:
        parser = engine_display_name(info.parser_engine) if info.parser_engine else "-"
        format_table.add_row(
            escape(info.display_name),
            escape(info.category.value),
            _support_text(info, lief_available),
            escape(parser),
        )
    console.print(format_table)

    _section(console, "DIAGNOSTIC NOTES")
    for note in _doctor_notes(report):
        console.print(f"  - {escape(note)}")
    if not lief_available:
        console.print(
            '  - [yellow]LIEF is missing; install with: pip install "revsolve[analysis]"[/yellow]'
        )

    _section(console, "SAFETY STATUS")
    console.print("  - Static triage only; analyzed binaries are never executed.")
    console.print("  - Network access is not used.")
    console.print(
        "  - External tool probes only run trusted local version commands "
        "with timeouts and bounded output."
    )


def _render_banner(console: Console) -> None:
    console.print(
        Panel.fit(
            f"[bold cyan]RevSolve[/bold cyan] {__version__} - Reverse Engineering Assistant",
            border_style="cyan",
        )
    )


def _section(console: Console, title: str) -> None:
    console.print(f"\n[bold cyan]\\[ {title} ][/bold cyan]")


def _format_size(size: int) -> str:
    if size < 1024:
        return f"{size} bytes"
    value = float(size)
    unit = "bytes"
    for candidate in ("KiB", "MiB", "GiB", "TiB"):
        value /= 1024.0
        unit = candidate
        if value < 1024.0:
            break
    return f"{size:,} bytes ({value:.2f} {unit})"


def _format_metadata_value(key: str, value: object) -> str:
    if value is None:
        return "Unknown"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if key == "slices" and isinstance(value, list):
        parts: list[str] = []
        for item in value:
            if isinstance(item, dict):
                architecture = item.get("architecture", "unknown")
                file_type = item.get("file_type", "unknown")
                entrypoint = item.get("entrypoint", "unknown")
                parts.append(f"{architecture} {file_type} (entry {entrypoint})")
            else:
                parts.append(str(item))
        return "; ".join(parts) if parts else "(none)"
    if isinstance(value, list):
        return ", ".join(str(item) for item in value) if value else "(none)"
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    if key == "byte_entropy" and isinstance(value, float):
        return f"{value:.4f}"
    return str(value)


def _parser_summary(artifact: BinaryArtifact) -> str:
    status = artifact.parser_status
    engine = engine_display_name(artifact.parser_engine) if artifact.parser_engine else "Parser"
    version = f" {artifact.parser_version}" if artifact.parser_version else ""
    if status is ParserStatus.PARSED:
        return f"Metadata extraction completed via {engine}{version}."
    if status is ParserStatus.PARTIAL:
        return f"Metadata extraction partially completed via {engine}{version}."
    if status is ParserStatus.FAILED:
        return f"Metadata extraction failed via {engine}{version}; see warnings."
    if status is ParserStatus.UNAVAILABLE:
        return f"Metadata extraction skipped because {engine} is not installed."
    if status is ParserStatus.SKIPPED:
        return "Metadata extraction skipped by the configured size limit."
    return "Metadata parsing was not performed (identification only / unsupported in v0.1)."


def _support_text(info: FormatInfo, lief_available: bool) -> str:
    if info.support_level is SupportLevel.METADATA:
        engine = engine_display_name(info.parser_engine or "parser")
        if info.parser_engine == "lief":
            state = "available" if lief_available else "not installed"
            return f"Metadata ({engine} {state})"
        return f"Metadata ({engine})"
    return info.support_level.value


def _engine_capability_table(capabilities: list[EngineCapability]) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan", padding=(0, 1))
    table.add_column("Engine", style="bold", no_wrap=True)
    table.add_column("Installed", no_wrap=True)
    table.add_column("Version", overflow="fold")
    table.add_column("RevSolve v0.1 capabilities", overflow="fold")
    for capability in capabilities:
        installed = Text("Yes", style="green") if capability.available else Text("No", style="dim")
        integrated = (
            ", ".join(operation.value for operation in capability.capabilities)
            if capability.capabilities
            else "None (adapter not implemented)"
        )
        table.add_row(
            escape(engine_display_name(capability.engine_name)),
            installed,
            escape(capability.version or "-"),
            escape(integrated),
        )
    return table


def _doctor_notes(report: DoctorReport) -> list[str]:
    notes: list[str] = []
    for capability in report.engines:
        name = engine_display_name(capability.engine_name)
        version = f" {capability.version}" if capability.version else ""
        if not capability.available:
            notes.append(f"{name}: not installed or not detected.")
        elif not capability.capabilities:
            notes.append(
                f"{name}{version}: installed, but no adapter is implemented in RevSolve v0.1."
            )
        else:
            notes.append(
                f"{name}{version}: ready for metadata parsing of ELF, PE, and Mach-O files."
            )
    return notes

"""Lightweight detection probes for external tools planned as future engines.

These probes only check installation and version. They never analyze, import, or
execute the user's sample binary.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import os
import re
import shutil
from pathlib import Path

from revsolve.core.config import AppConfig
from revsolve.core.errors import InputPathError
from revsolve.core.models import EngineCapability
from revsolve.utils.filesystem import read_header
from revsolve.utils.subprocess import run_tool

_VERSION_PATTERNS = {
    "rizin": re.compile(r"rizin\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
    "gdb": re.compile(r"GNU gdb[^0-9]*(\d+(?:\.\d+)+)", re.IGNORECASE),
}


def probe_external_engines(config: AppConfig) -> list[EngineCapability]:
    """Return capability records for optional tools that are not yet integrated."""

    return [
        _probe_ghidra(),
        _probe_rizin(config),
        _probe_capstone(),
        _probe_angr(),
        _probe_gdb(config),
    ]


def _probe_capstone() -> EngineCapability:
    available = _module_available("capstone")
    limitations = [
        "Capstone disassembly is not integrated in RevSolve v0.1; package detection only."
    ]
    if not available:
        limitations.insert(0, "Python package 'capstone' is not installed.")
    return EngineCapability(
        engine_name="capstone",
        available=available,
        version=_package_version("capstone") if available else None,
        limitations=limitations,
    )


def _probe_angr() -> EngineCapability:
    available = _module_available("angr")
    limitations = [
        "angr symbolic execution is not integrated in RevSolve v0.1; package detection only."
    ]
    if not available:
        limitations.insert(0, "Python package 'angr' is not installed.")
    return EngineCapability(
        engine_name="angr",
        available=available,
        version=_package_version("angr") if available else None,
        limitations=limitations,
    )


def _probe_rizin(config: AppConfig) -> EngineCapability:
    executable = shutil.which("rizin")
    limitations = [
        "Rizin static analysis is not integrated in RevSolve v0.1; executable detection only."
    ]
    version: str | None = None
    if executable is None:
        limitations.insert(0, "Rizin executable was not found on PATH.")
    else:
        run = run_tool(
            [executable, "-v"],
            timeout=config.tool_timeout_seconds,
            max_output_bytes=config.max_tool_output_bytes,
        )
        if run.timed_out or run.error or run.returncode != 0:
            limitations.append(
                f"Version probe failed: {run.error or f'exit code {run.returncode}'}."
            )
        else:
            version = _extract_version(_VERSION_PATTERNS["rizin"], run.stdout + run.stderr)
    return EngineCapability(
        engine_name="rizin",
        available=executable is not None,
        version=version,
        limitations=limitations,
        executable_path=executable,
    )


def _probe_gdb(config: AppConfig) -> EngineCapability:
    executable = shutil.which("gdb")
    limitations = [
        "GDB dynamic debugging is not integrated in RevSolve v0.1; executable detection only."
    ]
    version: str | None = None
    if executable is None:
        limitations.insert(0, "GDB executable was not found on PATH.")
    else:
        run = run_tool(
            [executable, "--version"],
            timeout=config.tool_timeout_seconds,
            max_output_bytes=config.max_tool_output_bytes,
        )
        if run.timed_out or run.error or run.returncode != 0:
            limitations.append(
                f"Version probe failed: {run.error or f'exit code {run.returncode}'}."
            )
        else:
            version = _extract_version(_VERSION_PATTERNS["gdb"], run.stdout + run.stderr)
    return EngineCapability(
        engine_name="gdb",
        available=executable is not None,
        version=version,
        limitations=limitations,
        executable_path=executable,
    )


def _probe_ghidra() -> EngineCapability:
    limitations = [
        "Ghidra headless analysis is not integrated in RevSolve v0.1; installation detection only."
    ]
    executable: Path | None = None
    version: str | None = None

    install_value = os.environ.get("GHIDRA_INSTALL_DIR") or os.environ.get("GHIDRA_HOME")
    if install_value:
        install_dir = Path(install_value).expanduser()
        if install_dir.is_dir():
            for relative in ("support/analyzeHeadless", "support/analyzeHeadless.bat"):
                candidate = install_dir / relative
                if candidate.is_file():
                    executable = candidate
                    break
            version = _read_ghidra_version(install_dir)
            if executable is None:
                limitations.insert(
                    0,
                    "GHIDRA_INSTALL_DIR/GHIDRA_HOME points to a directory without "
                    "support/analyzeHeadless.",
                )
        else:
            limitations.insert(
                0,
                "GHIDRA_INSTALL_DIR/GHIDRA_HOME is set, but the directory does not exist.",
            )

    if executable is None:
        found = shutil.which("analyzeHeadless") or shutil.which("analyzeHeadless.bat")
        if found:
            executable = Path(found)

    if executable is None and not any("GHIDRA_INSTALL_DIR" in line for line in limitations):
        limitations.insert(
            0,
            "Ghidra installation was not found (set GHIDRA_INSTALL_DIR or add "
            "analyzeHeadless to PATH).",
        )

    return EngineCapability(
        engine_name="ghidra",
        available=executable is not None,
        version=version,
        limitations=limitations,
        executable_path=str(executable) if executable is not None else None,
    )


def _read_ghidra_version(install_dir: Path) -> str | None:
    properties = install_dir / "Ghidra" / "application.properties"
    if not properties.is_file():
        return None
    try:
        text = read_header(properties, 64 * 1024).decode("utf-8", errors="replace")
    except InputPathError:
        return None
    match = re.search(r"^\s*application\.version\s*=\s*(\S+)", text, re.MULTILINE)
    return match.group(1) if match else None


def _module_available(module_name: str) -> bool:
    try:
        return importlib.util.find_spec(module_name) is not None
    except (ImportError, ValueError):
        return False


def _package_version(distribution_name: str) -> str | None:
    try:
        return importlib.metadata.version(distribution_name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _extract_version(pattern: re.Pattern[str], text: str) -> str | None:
    match = pattern.search(text)
    return match.group(1) if match else None

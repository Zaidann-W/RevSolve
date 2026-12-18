"""Tests for optional external engine probes."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from revsolve.adapters import external
from revsolve.core.config import AppConfig
from revsolve.utils.subprocess import ToolRun

CONFIG = AppConfig(tool_timeout_seconds=1.0, max_tool_output_bytes=1024)


def test_probe_external_engines_never_declares_capabilities(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(external.shutil, "which", lambda _name: None)
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    monkeypatch.delenv("GHIDRA_HOME", raising=False)
    engines = external.probe_external_engines(CONFIG)
    assert [engine.engine_name for engine in engines] == [
        "ghidra",
        "rizin",
        "capstone",
        "angr",
        "gdb",
    ]
    for engine in engines:
        assert engine.capabilities == []
        assert engine.limitations
    ghidra = engines[0]
    assert ghidra.available is False
    assert any("GHIDRA_INSTALL_DIR" in item for item in ghidra.limitations)


def test_probe_rizin_detected_with_version(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_which(name: str) -> str | None:
        return "/opt/rizin/bin/rizin" if name == "rizin" else None

    def fake_run(args: list[str], *, timeout: float, max_output_bytes: int) -> ToolRun:
        calls.append(list(args))
        assert timeout == CONFIG.tool_timeout_seconds
        assert max_output_bytes == CONFIG.max_tool_output_bytes
        return ToolRun(0, "rizin 0.7.1 @ linux-x86_64\n", "", truncated=False)

    monkeypatch.setattr(external.shutil, "which", fake_which)
    monkeypatch.setattr(external, "run_tool", fake_run)
    capability = external._probe_rizin(CONFIG)
    assert capability.available is True
    assert capability.version == "0.7.1"
    assert capability.executable_path == "/opt/rizin/bin/rizin"
    assert capability.capabilities == []
    assert calls == [["/opt/rizin/bin/rizin", "-v"]]


def test_probe_rizin_version_probe_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        external.shutil, "which", lambda name: "/usr/bin/rizin" if name == "rizin" else None
    )
    monkeypatch.setattr(
        external,
        "run_tool",
        lambda *_args, **_kwargs: ToolRun(None, "", "", timed_out=True, error="timed out"),
    )
    capability = external._probe_rizin(CONFIG)
    assert capability.available is True
    assert capability.version is None
    assert any("Version probe failed" in item for item in capability.limitations)


def test_probe_rizin_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(external.shutil, "which", lambda _name: None)
    capability = external._probe_rizin(CONFIG)
    assert capability.available is False
    assert capability.version is None
    assert capability.capabilities == []
    assert any("not found on PATH" in item for item in capability.limitations)


def test_probe_gdb_detected_with_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        external.shutil, "which", lambda name: "/usr/bin/gdb" if name == "gdb" else None
    )
    monkeypatch.setattr(
        external,
        "run_tool",
        lambda *_args, **_kwargs: ToolRun(
            0, "GNU gdb (GDB) 15.1\nCopyright (C) 2024", "", truncated=False
        ),
    )
    capability = external._probe_gdb(CONFIG)
    assert capability.available is True
    assert capability.version == "15.1"
    assert capability.executable_path == "/usr/bin/gdb"
    assert capability.capabilities == []


def test_probe_gdb_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(external.shutil, "which", lambda _name: None)
    capability = external._probe_gdb(CONFIG)
    assert capability.available is False
    assert capability.capabilities == []
    assert any("not found on PATH" in item for item in capability.limitations)


def _write_ghidra_install(root: Path, *, headless: bool = True) -> Path:
    if headless:
        support = root / "support"
        support.mkdir(parents=True)
        (support / "analyzeHeadless").write_text("#!/bin/sh\n", encoding="utf-8")
    app_dir = root / "Ghidra"
    app_dir.mkdir(parents=True)
    (app_dir / "application.properties").write_text(
        "application.name=Ghidra\napplication.version=11.2.1\n",
        encoding="utf-8",
    )
    return root


def test_probe_ghidra_from_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install = _write_ghidra_install(tmp_path / "ghidra")
    monkeypatch.setenv("GHIDRA_INSTALL_DIR", str(install))
    monkeypatch.setattr(external.shutil, "which", lambda _name: None)
    capability = external._probe_ghidra()
    assert capability.available is True
    assert capability.version == "11.2.1"
    assert capability.executable_path == str(install / "support" / "analyzeHeadless")
    assert capability.capabilities == []


def test_probe_ghidra_missing_headless_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install = _write_ghidra_install(tmp_path / "ghidra", headless=False)
    monkeypatch.setenv("GHIDRA_INSTALL_DIR", str(install))
    monkeypatch.delenv("GHIDRA_HOME", raising=False)
    monkeypatch.setattr(external.shutil, "which", lambda _name: None)
    capability = external._probe_ghidra()
    assert capability.available is False
    assert any("analyzeHeadless" in item for item in capability.limitations)


def test_probe_ghidra_env_points_to_missing_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GHIDRA_INSTALL_DIR", str(tmp_path / "missing"))
    monkeypatch.setattr(external.shutil, "which", lambda _name: None)
    capability = external._probe_ghidra()
    assert capability.available is False
    assert any("does not exist" in item for item in capability.limitations)


def test_probe_ghidra_found_on_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = tmp_path / "analyzeHeadless"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    monkeypatch.delenv("GHIDRA_HOME", raising=False)
    monkeypatch.setattr(
        external.shutil,
        "which",
        lambda name: str(fake) if name == "analyzeHeadless" else None,
    )
    capability = external._probe_ghidra()
    assert capability.available is True
    assert capability.executable_path == str(fake)
    assert capability.version is None


def test_python_package_probes_use_package_version(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(external, "_module_available", lambda _name: True)
    monkeypatch.setattr(external, "_package_version", lambda name: f"{name}-version")
    capstone = external._probe_capstone()
    angr = external._probe_angr()
    assert capstone.available is True
    assert capstone.version == "capstone-version"
    assert capstone.capabilities == []
    assert angr.available is True
    assert angr.version == "angr-version"
    assert angr.capabilities == []


def test_python_package_probes_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(external, "_module_available", lambda _name: False)
    capability = external._probe_capstone()
    assert capability.available is False
    assert capability.version is None
    assert any("not installed" in item for item in capability.limitations)


def test_ghidra_version_missing_properties(tmp_path: Path) -> None:
    assert external._read_ghidra_version(tmp_path) is None


def test_version_regex_extraction() -> None:
    pattern = re.compile(r"rizin\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)
    assert external._extract_version(pattern, "rizin 0.7.1") == "0.7.1"
    assert external._extract_version(pattern, "nothing here") is None

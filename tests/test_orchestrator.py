"""Tests for orchestration, triage, detection reports, and doctor."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from revsolve import __version__
from revsolve.adapters.lief import adapter as adapter_module
from revsolve.bootstrap import build_orchestrator, build_registry
from revsolve.core.config import AppConfig
from revsolve.core.errors import InputPathError
from revsolve.core.models import (
    AnalysisStatus,
    Architecture,
    BinaryFormat,
    Endianness,
    ParserStatus,
    SupportLevel,
)
from revsolve.core.orchestrator import Orchestrator
from revsolve.reporting.json import to_json_text, write_json_report


def _orchestrator(**config_overrides: object) -> Orchestrator:
    return build_orchestrator(AppConfig(**config_overrides))


def test_build_registry_includes_lief_and_external_probes() -> None:
    registry = build_registry(AppConfig())
    names = [capability.engine_name for capability in registry.capabilities()]
    assert names == ["lief", "ghidra", "rizin", "capstone", "angr", "gdb"]
    lief = registry.get_capability("lief")
    assert lief is not None
    assert lief.available is True
    for name in names[1:]:
        capability = registry.get_capability(name)
        assert capability is not None
        assert capability.capabilities == []


def test_formats_list_report() -> None:
    report = _orchestrator().formats_list()
    assert report.schema_version == "0.1"
    assert report.command == "formats.list"
    assert report.lief_available is True
    formats = [info.format for info in report.formats]
    assert BinaryFormat.ELF in formats
    assert BinaryFormat.PE in formats
    assert BinaryFormat.MACHO in formats
    assert BinaryFormat.MACHO_FAT in formats
    assert BinaryFormat.JAVA_CLASS in formats
    assert BinaryFormat.DEX in formats
    assert BinaryFormat.OAT in formats
    assert BinaryFormat.WASM in formats
    assert None in formats
    raw = next(info for info in report.formats if info.format is None)
    assert raw.support_level is SupportLevel.PLANNED


def test_formats_list_reports_lief_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(adapter_module, "load_lief", lambda: None)
    report = _orchestrator().formats_list()
    assert report.lief_available is False


def test_detection_report_for_elf(sample_elf: Path) -> None:
    report = _orchestrator().detection_report(sample_elf)
    assert report.command == "formats.detect"
    assert report.schema_version == "0.1"
    assert report.file_path == str(sample_elf.resolve())
    assert report.file_size == 64
    assert report.detection.format is BinaryFormat.ELF
    assert report.category.value == "Native Executable"
    assert report.support_level is SupportLevel.METADATA
    assert "Available" in report.parser_support
    assert "LIEF" in report.parser_support


def test_detection_report_support_labels(fixtures_dir: Path) -> None:
    orchestrator = _orchestrator()
    wasm = orchestrator.detection_report(fixtures_dir / "wasm" / "sample.wasm")
    assert wasm.support_level is SupportLevel.IDENTIFICATION
    assert "Identification only" in wasm.parser_support
    unknown = orchestrator.detection_report(fixtures_dir / "unknown" / "random.bin")
    assert unknown.detection.format is BinaryFormat.UNKNOWN
    assert unknown.support_level is SupportLevel.PLANNED
    assert "Not supported" in unknown.parser_support


def test_detection_report_lief_unavailable(
    sample_elf: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter_module, "load_lief", lambda: None)
    report = _orchestrator().detection_report(sample_elf)
    assert "Unavailable" in report.parser_support
    assert "LIEF" in report.parser_support


def test_detection_report_invalid_path(tmp_path: Path) -> None:
    with pytest.raises(InputPathError):
        _orchestrator().detection_report(tmp_path / "missing.bin")


def test_triage_elf_full_report(sample_elf: Path) -> None:
    report = _orchestrator().triage(sample_elf)
    artifact = report.artifact
    assert report.schema_version == "0.1"
    assert report.execution_performed is False
    assert report.network_access_performed is False
    assert artifact.file_name == "sample_elf64_x86_64"
    assert artifact.file_path == str(sample_elf.resolve())
    assert artifact.file_size == 64
    assert artifact.sha256 == hashlib.sha256(sample_elf.read_bytes()).hexdigest()
    assert artifact.detected_format is BinaryFormat.ELF
    assert artifact.architecture is Architecture.X86_64
    assert artifact.architectures == [Architecture.X86_64]
    assert artifact.bitness == 64
    assert artifact.endianness is Endianness.LITTLE
    assert artifact.platform == "Unix (System V ABI)"
    assert artifact.file_type == "Executable"
    assert artifact.parser_status is ParserStatus.PARSED
    assert artifact.parser_engine == "lief"
    assert artifact.parser_version is not None
    assert artifact.warnings == []
    assert isinstance(artifact.metadata["byte_entropy"], float)
    assert artifact.metadata["entrypoint"] == "0x401000"

    assert [result.analysis_type for result in report.analysis_results] == [
        "format_detection",
        "metadata_parsing",
    ]
    assert report.analysis_results[0].status is AnalysisStatus.COMPLETED
    assert report.analysis_results[1].status is AnalysisStatus.COMPLETED
    assert report.analysis_results[1].engine == "lief"
    assert len(report.capabilities) == 6
    assert any("not executed" in item for item in report.limitations)
    assert report.next_steps


def test_triage_pe_and_universal(fixtures_dir: Path) -> None:
    orchestrator = _orchestrator()
    pe = orchestrator.triage(fixtures_dir / "pe" / "sample_pe32plus_x64.exe")
    assert pe.artifact.architecture is Architecture.X86_64
    assert pe.artifact.bitness == 64
    assert pe.artifact.platform == "Windows"
    assert pe.artifact.detected_format is BinaryFormat.PE

    universal = orchestrator.triage(fixtures_dir / "macho" / "sample_universal")
    assert universal.artifact.detected_format is BinaryFormat.MACHO_FAT
    assert universal.artifact.architecture is Architecture.UNKNOWN
    assert universal.artifact.architectures == [
        Architecture.X86_64,
        Architecture.AARCH64,
    ]
    assert universal.artifact.file_type == "Universal binary (2 slices)"


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        ("bytecode/Sample.class", BinaryFormat.JAVA_CLASS),
        ("bytecode/classes.dex", BinaryFormat.DEX),
        ("bytecode/sample.oat", BinaryFormat.OAT),
        ("wasm/sample.wasm", BinaryFormat.WASM),
    ],
)
def test_triage_identification_only_formats(
    fixtures_dir: Path, relative: str, expected: BinaryFormat
) -> None:
    report = _orchestrator().triage(fixtures_dir / relative)
    artifact = report.artifact
    assert artifact.detected_format is expected
    assert artifact.parser_status is ParserStatus.UNSUPPORTED
    assert artifact.architecture is Architecture.UNKNOWN
    assert artifact.bitness is None
    assert artifact.endianness is Endianness.UNKNOWN
    assert artifact.platform is None
    assert artifact.parser_engine is None
    assert set(artifact.metadata) == {"byte_entropy"}
    assert report.analysis_results[1].status is AnalysisStatus.UNSUPPORTED
    assert any("signature only" in warning for warning in artifact.warnings)
    assert any("limited to signature identification" in item for item in report.limitations)


def test_triage_unknown_and_empty_files(fixtures_dir: Path) -> None:
    orchestrator = _orchestrator()
    unknown = orchestrator.triage(fixtures_dir / "unknown" / "random.bin")
    assert unknown.artifact.detected_format is BinaryFormat.UNKNOWN
    assert unknown.artifact.parser_status is ParserStatus.UNSUPPORTED
    assert unknown.artifact.warnings == ["No known binary format signature matched."]
    assert any("raw/firmware" in item for item in unknown.limitations)
    assert any("hex viewer" in step for step in unknown.next_steps)

    empty = orchestrator.triage(fixtures_dir / "unknown" / "empty.bin")
    assert empty.artifact.file_size == 0
    assert empty.artifact.sha256 == hashlib.sha256(b"").hexdigest()
    assert empty.artifact.metadata["byte_entropy"] == 0.0
    assert empty.artifact.parser_status is ParserStatus.UNSUPPORTED


def test_triage_malformed_files_report_failures(fixtures_dir: Path) -> None:
    orchestrator = _orchestrator()
    malformed_pe = orchestrator.triage(fixtures_dir / "pe" / "malformed_pe")
    assert malformed_pe.artifact.parser_status is ParserStatus.FAILED
    assert malformed_pe.artifact.architecture is Architecture.UNKNOWN
    assert malformed_pe.artifact.warnings
    assert malformed_pe.analysis_results[1].status is AnalysisStatus.FAILED
    assert any("could not parse" in item for item in malformed_pe.limitations)

    truncated_macho = orchestrator.triage(fixtures_dir / "macho" / "truncated_macho")
    assert truncated_macho.artifact.detected_format is BinaryFormat.MACHO
    assert truncated_macho.artifact.parser_status is ParserStatus.FAILED

    truncated_elf = orchestrator.triage(fixtures_dir / "elf" / "truncated_elf")
    assert truncated_elf.artifact.parser_status is ParserStatus.PARTIAL
    assert truncated_elf.artifact.architecture is Architecture.UNKNOWN
    assert truncated_elf.analysis_results[1].status is AnalysisStatus.PARTIAL
    assert any("reported as unknown" in item for item in truncated_elf.limitations)


def test_triage_skips_parser_when_over_configured_limit(sample_elf: Path) -> None:
    report = _orchestrator(max_parse_bytes=8).triage(sample_elf)
    assert report.artifact.parser_status is ParserStatus.SKIPPED
    assert report.artifact.architecture is Architecture.UNKNOWN
    assert report.analysis_results[1].status is AnalysisStatus.SKIPPED
    assert any("REVSOLVE_MAX_PARSE_BYTES" in item for item in report.limitations)
    assert any("size limit" in step for step in report.next_steps)
    assert any("REVSOLVE_MAX_PARSE_BYTES" in step for step in report.next_steps)


def test_triage_when_lief_unavailable(sample_elf: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(adapter_module, "load_lief", lambda: None)
    report = _orchestrator().triage(sample_elf)
    assert report.artifact.parser_status is ParserStatus.UNAVAILABLE
    assert report.artifact.parser_engine == "lief"
    assert report.artifact.parser_version is None
    assert report.artifact.architecture is Architecture.UNKNOWN
    assert report.analysis_results[1].status is AnalysisStatus.SKIPPED
    assert any("LIEF is not installed" in warning for warning in report.artifact.warnings)
    assert any("pip install" in step for step in report.next_steps)
    assert any("LIEF is not installed" in item for item in report.limitations)
    lief_capability = next(cap for cap in report.capabilities if cap.engine_name == "lief")
    assert lief_capability.available is False


def test_triage_never_executes_user_file(tmp_path: Path) -> None:
    sentinel = tmp_path / "executed.txt"
    sample = tmp_path / "payload.py"
    sample.write_text(
        f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('ran')\n",
        encoding="utf-8",
    )
    report = _orchestrator().triage(sample)
    assert report.artifact.detected_format is BinaryFormat.UNKNOWN
    assert report.execution_performed is False
    assert not sentinel.exists()


def test_triage_invalid_paths(tmp_path: Path) -> None:
    orchestrator = _orchestrator()
    with pytest.raises(InputPathError):
        orchestrator.triage(tmp_path / "missing.bin")
    with pytest.raises(InputPathError):
        orchestrator.triage(tmp_path)


def test_doctor_report() -> None:
    report = _orchestrator().doctor()
    assert report.revsolve_version == __version__
    assert report.environment["python_version"]
    assert report.environment["os"]
    assert report.environment["machine"]
    packages = {package.name: package for package in report.packages}
    assert set(packages) == {"typer", "rich", "pydantic", "lief"}
    assert packages["typer"].required is True
    assert packages["lief"].required is False
    assert packages["lief"].installed is True
    assert len(report.engines) == 6
    assert any(info.format is None for info in report.formats)
    assert "never executed" in report.execution_policy


def test_json_round_trip_and_file_output(sample_pe: Path, tmp_path: Path) -> None:
    report = _orchestrator().triage(sample_pe)
    text = to_json_text(report)
    assert text.endswith("\n")
    assert '"schema_version": "0.1"' in text
    assert '"execution_performed": false' in text
    target = write_json_report(report, tmp_path / "nested" / "triage.json")
    assert target.read_text(encoding="utf-8") == text

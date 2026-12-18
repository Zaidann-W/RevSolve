"""Tests for the LIEF metadata adapter against synthetic fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from revsolve.adapters.lief import (
    LiefAdapter,
    lief_available,
    lief_version,
)
from revsolve.adapters.lief import adapter as adapter_module
from revsolve.core.models import (
    Architecture,
    BinaryFormat,
    Endianness,
    EngineOperation,
    ParserStatus,
)
from revsolve.formats.detector import detect_file

pytestmark = pytest.mark.skipif(not lief_available(), reason="LIEF is not installed")


def _parse(adapter: LiefAdapter, path: Path, max_bytes: int = 1024 * 1024):
    return adapter.parse(path, detect_file(path), max_parse_bytes=max_bytes)


def test_lief_available_and_version() -> None:
    assert lief_available() is True
    version = lief_version()
    assert version is not None
    assert version.startswith("1.")


def test_lief_capability() -> None:
    capability = LiefAdapter().capability()
    assert capability.engine_name == "lief"
    assert capability.available is True
    assert capability.version == lief_version()
    assert capability.capabilities == [EngineOperation.METADATA]
    assert set(capability.supported_formats) == {
        BinaryFormat.ELF,
        BinaryFormat.PE,
        BinaryFormat.MACHO,
        BinaryFormat.MACHO_FAT,
    }
    assert Architecture.X86_64 in capability.supported_architectures
    assert Architecture.AARCH64 in capability.supported_architectures
    assert capability.executable_path is None
    assert any("metadata parsing" in item for item in capability.limitations)


def test_parse_elf64_x86_64(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "elf" / "sample_elf64_x86_64")
    assert result.parser_status is ParserStatus.PARSED
    assert result.architecture is Architecture.X86_64
    assert result.architectures == [Architecture.X86_64]
    assert result.bitness == 64
    assert result.endianness is Endianness.LITTLE
    assert result.platform == "Unix (System V ABI)"
    assert result.file_type == "Executable"
    assert result.metadata["elf_class"] == "ELF64"
    assert result.metadata["entrypoint"] == "0x401000"
    assert result.metadata["is_pie"] is False
    assert result.metadata["section_count"] == 0
    assert result.warnings == []


def test_parse_elf32_x86(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "elf" / "sample_elf32_x86")
    assert result.parser_status is ParserStatus.PARSED
    assert result.architecture is Architecture.X86
    assert result.bitness == 32
    assert result.endianness is Endianness.LITTLE
    assert result.metadata["entrypoint"] == "0x8048000"


def test_parse_elf32_mips_big_endian(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "elf" / "sample_elf32_mips_be")
    assert result.parser_status is ParserStatus.PARSED
    assert result.architecture is Architecture.MIPS
    assert result.bitness == 32
    assert result.endianness is Endianness.BIG


def test_parse_truncated_elf_is_partial(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "elf" / "truncated_elf")
    assert result.parser_status is ParserStatus.PARTIAL
    assert result.architecture is Architecture.UNKNOWN
    assert result.bitness is None
    assert result.endianness is Endianness.UNKNOWN
    assert result.platform is None
    assert result.warnings


def test_parse_malformed_elf_header_is_partial(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "elf" / "malformed_elf_header")
    assert result.parser_status is ParserStatus.PARTIAL
    assert result.architecture is Architecture.UNKNOWN
    assert result.bitness is None
    assert result.warnings


def test_parse_pe32_plus_x64(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "pe" / "sample_pe32plus_x64.exe")
    assert result.parser_status is ParserStatus.PARSED
    assert result.architecture is Architecture.X86_64
    assert result.bitness == 64
    assert result.endianness is Endianness.LITTLE
    assert result.platform == "Windows"
    assert result.file_type == "PE32+ executable (console subsystem)"
    assert result.metadata["pe_type"] == "PE32_PLUS"
    assert result.metadata["machine_type"] == "AMD64"
    assert result.metadata["subsystem"] == "WINDOWS_CUI"
    assert result.metadata["entrypoint"] == "0x140001000"
    assert result.metadata["image_base"] == "0x140000000"
    assert result.metadata["is_dll"] is False
    assert result.metadata["has_signatures"] is False


def test_parse_pe32_x86(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "pe" / "sample_pe32_x86.exe")
    assert result.parser_status is ParserStatus.PARSED
    assert result.architecture is Architecture.X86
    assert result.bitness == 32
    assert result.platform == "Windows"
    assert result.file_type == "PE32 executable (GUI subsystem)"
    assert result.metadata["pe_type"] == "PE32"
    assert result.metadata["subsystem"] == "WINDOWS_GUI"
    assert result.metadata["image_base"] == "0x400000"


def test_parse_malformed_pe_fails(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "pe" / "malformed_pe")
    assert result.parser_status is ParserStatus.FAILED
    assert result.architecture is Architecture.UNKNOWN
    assert result.warnings
    assert "no binary object" in result.warnings[0]


def test_parse_macho64_x86_64(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "macho" / "sample_macho64_x86_64")
    assert result.parser_status is ParserStatus.PARSED
    assert result.architecture is Architecture.X86_64
    assert result.bitness == 64
    assert result.endianness is Endianness.LITTLE
    assert result.platform == "Apple (Mach-O)"
    assert result.file_type == "Executable"
    assert result.metadata["cpu_type"] == "X86_64"
    assert result.metadata["file_type"] == "EXECUTE"
    assert result.metadata["segment_count"] == 0


def test_parse_macho64_arm64(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "macho" / "sample_macho64_arm64")
    assert result.parser_status is ParserStatus.PARSED
    assert result.architecture is Architecture.AARCH64
    assert result.bitness == 64
    assert result.metadata["cpu_type"] == "ARM64"


def test_parse_macho32_x86(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "macho" / "sample_macho32_x86")
    assert result.parser_status is ParserStatus.PARSED
    assert result.architecture is Architecture.X86
    assert result.bitness == 32
    assert result.endianness is Endianness.LITTLE


def test_parse_universal_macho(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "macho" / "sample_universal")
    assert result.parser_status is ParserStatus.PARSED
    assert result.architecture is Architecture.UNKNOWN
    assert result.architectures == [Architecture.X86_64, Architecture.AARCH64]
    assert result.bitness == 64
    assert result.endianness is Endianness.LITTLE
    assert result.platform == "Apple (Mach-O)"
    assert result.file_type == "Universal binary (2 slices)"
    assert result.metadata["slice_count"] == 2
    slices = result.metadata["slices"]
    assert isinstance(slices, list)
    assert [item["architecture"] for item in slices] == ["x86_64", "aarch64"]
    assert result.warnings == []


def test_parse_truncated_macho_fails(fixtures_dir: Path) -> None:
    result = _parse(LiefAdapter(), fixtures_dir / "macho" / "truncated_macho")
    assert result.parser_status is ParserStatus.FAILED
    assert result.architecture is Architecture.UNKNOWN
    assert result.warnings


def test_parse_skips_file_over_size_limit(fixtures_dir: Path) -> None:
    result = _parse(
        LiefAdapter(),
        fixtures_dir / "elf" / "sample_elf64_x86_64",
        max_bytes=8,
    )
    assert result.parser_status is ParserStatus.SKIPPED
    assert result.architecture is Architecture.UNKNOWN
    assert result.metadata == {}
    assert any("REVSOLVE_MAX_PARSE_BYTES" in warning for warning in result.warnings)


def test_parse_detects_object_type_mismatch(fixtures_dir: Path) -> None:
    path = fixtures_dir / "pe" / "sample_pe32plus_x64.exe"
    elf_detection = detect_file(fixtures_dir / "elf" / "sample_elf64_x86_64")
    result = LiefAdapter().parse(path, elf_detection, max_parse_bytes=1024 * 1024)
    assert result.parser_status is ParserStatus.FAILED
    assert any("unexpected object type" in warning for warning in result.warnings)


def test_unavailable_lief_capability(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(adapter_module, "load_lief", lambda: None)
    adapter = LiefAdapter()
    capability = adapter.capability()
    assert capability.available is False
    assert capability.version is None
    assert capability.capabilities == [EngineOperation.METADATA]
    assert any("pip install" in item for item in capability.limitations)
    assert adapter_module.lief_available() is False
    assert adapter_module.lief_version() is None


def test_unavailable_lief_parse_returns_unavailable(
    fixtures_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = fixtures_dir / "elf" / "sample_elf64_x86_64"
    detection = detect_file(path)
    monkeypatch.setattr(adapter_module, "load_lief", lambda: None)
    result = LiefAdapter().parse(path, detection, max_parse_bytes=1024 * 1024)
    assert result.parser_status is ParserStatus.UNAVAILABLE
    assert result.warnings == ["LIEF is not installed; metadata parsing was skipped."]


def test_lief_logging_is_disabled_after_load() -> None:
    module = adapter_module.load_lief()
    assert module is not None
    assert module.logging.get_level() == module.logging.LEVEL.OFF

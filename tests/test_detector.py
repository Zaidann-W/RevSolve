"""Tests for signature-based format detection."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from revsolve.core.errors import InputPathError
from revsolve.core.models import BinaryFormat
from revsolve.formats.detector import (
    HEADER_READ_SIZE,
    detect_bytes,
    detect_file,
)


def test_detect_elf_bytes() -> None:
    result = detect_bytes(b"\x7fELF" + b"\x00" * 60)
    assert result.format is BinaryFormat.ELF
    assert result.confidence > 0.9
    assert result.recognized is True
    assert "ELF" in result.evidence[0]


def test_detect_empty_is_unknown() -> None:
    result = detect_bytes(b"")
    assert result.format is BinaryFormat.UNKNOWN
    assert result.confidence == 0.0
    assert result.recognized is False
    assert "empty" in result.evidence[0].lower()


def test_detect_random_is_unknown() -> None:
    result = detect_bytes(b"not a known binary format")
    assert result.format is BinaryFormat.UNKNOWN
    assert "No known binary format" in result.evidence[0]


@pytest.mark.parametrize(
    ("magic", "label"),
    [
        (b"\xce\xfa\xed\xfe", "32-bit, little-endian"),
        (b"\xcf\xfa\xed\xfe", "64-bit, little-endian"),
        (b"\xfe\xed\xfa\xce", "32-bit, big-endian"),
        (b"\xfe\xed\xfa\xcf", "64-bit, big-endian"),
    ],
)
def test_detect_macho_magics(magic: bytes, label: str) -> None:
    result = detect_bytes(magic + b"\x00" * 28)
    assert result.format is BinaryFormat.MACHO
    assert result.confidence > 0.9
    assert label in result.evidence[0]


def _pe_header(pe_offset: int = 0x80, signature: bytes = b"PE\x00\x00") -> bytes:
    header = bytearray(max(pe_offset + 8, 0x40))
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, pe_offset)
    header[pe_offset : pe_offset + 4] = signature
    return bytes(header)


def test_detect_pe_requires_mz_and_pe_signature() -> None:
    result = detect_bytes(_pe_header())
    assert result.format is BinaryFormat.PE
    assert result.confidence > 0.9
    assert any("0x80" in item for item in result.evidence)


def test_detect_pe_rejects_mz_only() -> None:
    result = detect_bytes(b"MZ" + b"\x00" * 62)
    assert result.format is BinaryFormat.UNKNOWN
    assert any("MZ" in item for item in result.evidence)


def test_detect_pe_rejects_too_short_header() -> None:
    result = detect_bytes(b"MZ" + b"\x00" * 10)
    assert result.format is BinaryFormat.UNKNOWN
    assert any("too short" in item for item in result.evidence)


def test_detect_pe_rejects_missing_signature() -> None:
    result = detect_bytes(_pe_header(signature=b"NOPE"))
    assert result.format is BinaryFormat.UNKNOWN
    assert any("PE" in item for item in result.evidence)


def test_detect_pe_rejects_offset_outside_header_window() -> None:
    header = bytearray(0x80)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x4000)
    result = detect_bytes(bytes(header))
    assert result.format is BinaryFormat.UNKNOWN
    assert any("offset" in item for item in result.evidence)


def test_detect_pe_rejects_offset_before_dos_header() -> None:
    result = detect_bytes(_pe_header(pe_offset=0x20))
    assert result.format is BinaryFormat.UNKNOWN


def test_detect_pe_accepts_pe_signature_at_window_end() -> None:
    header = bytearray(HEADER_READ_SIZE)
    header[0:2] = b"MZ"
    offset = HEADER_READ_SIZE - 4
    struct.pack_into("<I", header, 0x3C, offset)
    header[offset : offset + 4] = b"PE\x00\x00"
    result = detect_bytes(bytes(header))
    assert result.format is BinaryFormat.PE


def test_detect_fat_macho() -> None:
    header = struct.pack(">II", 0xCAFEBABE, 2) + b"\x00" * 40
    result = detect_bytes(header)
    assert result.format is BinaryFormat.MACHO_FAT
    assert result.confidence > 0.9
    assert any("2 architecture slice" in item for item in result.evidence)


def test_detect_fat_macho_truncated_table() -> None:
    header = struct.pack(">II", 0xCAFEBABE, 2)
    result = detect_bytes(header)
    assert result.format is BinaryFormat.MACHO_FAT
    assert 0.8 <= result.confidence < 0.99
    assert any("truncated" in item for item in result.evidence)


def test_detect_byte_swapped_fat_macho() -> None:
    header = struct.pack("<II", 0xCAFEBABE, 2) + b"\x00" * 40
    result = detect_bytes(header)
    assert result.format is BinaryFormat.MACHO_FAT
    assert any("byte-swapped" in item for item in result.evidence)


def test_detect_byte_swapped_fat_with_implausible_count_is_unknown() -> None:
    header = struct.pack("<II", 0xCAFEBABE, 0)
    result = detect_bytes(header)
    assert result.format is BinaryFormat.UNKNOWN


@pytest.mark.parametrize("major", [45, 52, 65, 100])
def test_detect_java_class_versions(major: int) -> None:
    header = struct.pack(">IHH", 0xCAFEBABE, 0, major) + b"\x00" * 16
    result = detect_bytes(header)
    assert result.format is BinaryFormat.JAVA_CLASS
    assert result.confidence > 0.9
    assert f"{major}.0" in result.evidence[1]


def test_detect_java_class_with_minor_version() -> None:
    header = struct.pack(">IHH", 0xCAFEBABE, 3, 45) + b"\x00" * 16
    result = detect_bytes(header)
    assert result.format is BinaryFormat.JAVA_CLASS
    assert "45.3" in result.evidence[1]


@pytest.mark.parametrize("major", [0, 44, 101, 0xFFFF])
def test_detect_java_class_rejects_unsupported_major(major: int) -> None:
    header = struct.pack(">IHH", 0xCAFEBABE, 0, major) + b"\x00" * 16
    result = detect_bytes(header)
    assert result.format is BinaryFormat.UNKNOWN


def test_detect_ambiguous_four_byte_cafebabe_is_unknown() -> None:
    result = detect_bytes(b"\xca\xfe\xba\xbe")
    assert result.format is BinaryFormat.UNKNOWN
    assert "ambiguous" in result.evidence[0]


def test_detect_dex_valid_version() -> None:
    result = detect_bytes(b"dex\n035\x00" + b"\x00" * 16)
    assert result.format is BinaryFormat.DEX
    assert result.confidence > 0.95
    assert any("035" in item for item in result.evidence)


def test_detect_dex_nonstandard_version() -> None:
    result = detect_bytes(b"dex\nxyz\x00")
    assert result.format is BinaryFormat.DEX
    assert 0.85 <= result.confidence < 0.95


def test_detect_dex_truncated() -> None:
    result = detect_bytes(b"dex\n")
    assert result.format is BinaryFormat.DEX
    assert any("truncated" in item for item in result.evidence)


def test_detect_oat() -> None:
    result = detect_bytes(b"oat\n064\x00")
    assert result.format is BinaryFormat.OAT
    assert result.recognized is True


def test_detect_wasm_standard_version() -> None:
    result = detect_bytes(b"\x00asm\x01\x00\x00\x00")
    assert result.format is BinaryFormat.WASM
    assert result.confidence > 0.95


def test_detect_wasm_nonstandard_version() -> None:
    result = detect_bytes(b"\x00asm\x02\x00\x00\x00")
    assert result.format is BinaryFormat.WASM
    assert 0.9 <= result.confidence < 0.99
    assert any("not the standard" in item for item in result.evidence)


def test_detect_wasm_truncated() -> None:
    result = detect_bytes(b"\x00asm\x01")
    assert result.format is BinaryFormat.WASM
    assert 0.85 <= result.confidence < 0.95


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        ("elf/sample_elf64_x86_64", BinaryFormat.ELF),
        ("pe/sample_pe32plus_x64.exe", BinaryFormat.PE),
        ("macho/sample_macho64_x86_64", BinaryFormat.MACHO),
        ("macho/sample_universal", BinaryFormat.MACHO_FAT),
        ("bytecode/Sample.class", BinaryFormat.JAVA_CLASS),
        ("bytecode/classes.dex", BinaryFormat.DEX),
        ("bytecode/sample.oat", BinaryFormat.OAT),
        ("wasm/sample.wasm", BinaryFormat.WASM),
        ("unknown/random.bin", BinaryFormat.UNKNOWN),
        ("unknown/empty.bin", BinaryFormat.UNKNOWN),
        ("unknown/ambiguous_cafebabe.bin", BinaryFormat.UNKNOWN),
        ("unknown/mz_only.bin", BinaryFormat.UNKNOWN),
    ],
)
def test_detect_generated_fixtures(
    fixtures_dir: Path, relative: str, expected: BinaryFormat
) -> None:
    assert detect_file(fixtures_dir / relative).format is expected


def test_detect_truncated_signatures(fixtures_dir: Path) -> None:
    assert detect_file(fixtures_dir / "elf" / "truncated_elf").format is BinaryFormat.ELF
    assert detect_file(fixtures_dir / "macho" / "truncated_macho").format is BinaryFormat.MACHO


def test_detect_file_missing_raises_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputPathError):
        detect_file(tmp_path / "missing.bin")


def test_detect_file_reads_only_bounded_header(tmp_path: Path) -> None:
    path = tmp_path / "sparse.bin"
    with path.open("wb") as handle:
        handle.truncate(1024 * 1024)
    assert detect_file(path).format is BinaryFormat.UNKNOWN

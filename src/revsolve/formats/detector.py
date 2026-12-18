"""Magic-byte format identification, kept separate from format parsing."""

from __future__ import annotations

import struct
from pathlib import Path

from revsolve.core.models import BinaryFormat, FormatDetection
from revsolve.utils.filesystem import read_header

HEADER_READ_SIZE = 4096
MAX_PLAUSIBLE_FAT_ARCHES = 32

ELF_MAGIC = b"\x7fELF"
MACHO_MAGICS: dict[bytes, str] = {
    b"\xce\xfa\xed\xfe": "Mach-O 32-bit, little-endian",
    b"\xcf\xfa\xed\xfe": "Mach-O 64-bit, little-endian",
    b"\xfe\xed\xfa\xce": "Mach-O 32-bit, big-endian",
    b"\xfe\xed\xfa\xcf": "Mach-O 64-bit, big-endian",
}
FAT_MAGIC = b"\xca\xfe\xba\xbe"
FAT_CIGAM = b"\xbe\xba\xfe\xca"
WASM_MAGIC = b"\x00asm"
DEX_MAGIC = b"dex\n"
OAT_MAGIC = b"oat\n"


def detect_file(path: Path) -> FormatDetection:
    """Identify a file from at most ``HEADER_READ_SIZE`` header bytes."""

    return detect_bytes(read_header(path, HEADER_READ_SIZE))


def detect_bytes(header: bytes) -> FormatDetection:
    """Identify a format from a bounded header prefix without executing anything."""

    if not header:
        return _unknown(["File is empty; no signature bytes are available."])

    if header.startswith(ELF_MAGIC):
        return FormatDetection(
            format=BinaryFormat.ELF,
            confidence=0.99,
            evidence=["ELF magic 7F 45 4C 46 matched."],
        )

    magic = header[:4]
    if magic in MACHO_MAGICS:
        return FormatDetection(
            format=BinaryFormat.MACHO,
            confidence=0.99,
            evidence=[
                f"{MACHO_MAGICS[magic]} magic {magic.hex(' ').upper()} matched.",
            ],
        )

    if header.startswith(b"MZ"):
        return _detect_pe(header)

    if header.startswith(WASM_MAGIC):
        return _detect_wasm(header)

    if header.startswith(DEX_MAGIC):
        return _detect_dex(header)

    if header.startswith(OAT_MAGIC):
        return FormatDetection(
            format=BinaryFormat.OAT,
            confidence=0.99,
            evidence=["OAT magic 6F 61 74 0A matched."],
        )

    if magic in (FAT_MAGIC, FAT_CIGAM):
        return _detect_cafebabe(header)

    return _unknown(["No known binary format signature matched."])


def _detect_pe(header: bytes) -> FormatDetection:
    if len(header) < 0x40:
        return _unknown(
            ["DOS MZ prefix matched, but the file is too short for the PE header offset."]
        )

    pe_offset = int.from_bytes(header[0x3C:0x40], "little")
    if pe_offset < 0x40 or pe_offset + 4 > len(header):
        return _unknown(
            [
                "DOS MZ prefix matched, but the PE header offset points outside the header window.",
            ]
        )
    if header[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return _unknown(
            ["DOS MZ prefix matched, but no PE\\0\\0 signature was found at the header offset."]
        )
    return FormatDetection(
        format=BinaryFormat.PE,
        confidence=0.99,
        evidence=[
            "DOS MZ signature 4D 5A matched.",
            f"PE signature 50 45 00 00 matched at offset 0x{pe_offset:X}.",
        ],
    )


def _detect_wasm(header: bytes) -> FormatDetection:
    if len(header) < 8:
        return FormatDetection(
            format=BinaryFormat.WASM,
            confidence=0.90,
            evidence=[
                "WebAssembly magic 00 61 73 6D matched; file is truncated before the version."
            ],
        )
    version = header[4:8]
    if version == b"\x01\x00\x00\x00":
        return FormatDetection(
            format=BinaryFormat.WASM,
            confidence=0.99,
            evidence=["WebAssembly magic 00 61 73 6D matched with standard version 1."],
        )
    return FormatDetection(
        format=BinaryFormat.WASM,
        confidence=0.95,
        evidence=[
            "WebAssembly magic 00 61 73 6D matched.",
            f"Version field is {version.hex(' ').upper()}, not the standard 01 00 00 00.",
        ],
    )


def _detect_dex(header: bytes) -> FormatDetection:
    evidence = ["DEX magic 64 65 78 0A matched."]
    if len(header) >= 8 and header[4:7].isdigit() and header[7:8] == b"\x00":
        version = header[4:7].decode("ascii")
        evidence.append(f"DEX version {version} header found.")
        confidence = 0.99
    elif len(header) >= 7:
        evidence.append("DEX version field is incomplete or non-standard.")
        confidence = 0.90
    else:
        evidence.append("File is truncated after the DEX magic.")
        confidence = 0.90
    return FormatDetection(format=BinaryFormat.DEX, confidence=confidence, evidence=evidence)


def _detect_cafebabe(header: bytes) -> FormatDetection:
    """Resolve the shared 0xCAFEBABE prefix used by Java Class and Fat Mach-O."""

    if len(header) < 8:
        return _unknown(
            [
                "0xCAFEBABE prefix matched, but it is ambiguous between Java Class and "
                "Mach-O Universal without the next four bytes.",
            ]
        )

    is_big_endian_fat = header[:4] == FAT_MAGIC
    order = ">" if is_big_endian_fat else "<"
    declared_arches = struct.unpack(f"{order}I", header[4:8])[0]
    fat_label = "big-endian" if is_big_endian_fat else "byte-swapped"

    if 1 <= declared_arches <= MAX_PLAUSIBLE_FAT_ARCHES:
        table_end = 8 + declared_arches * 20
        if len(header) >= table_end:
            return FormatDetection(
                format=BinaryFormat.MACHO_FAT,
                confidence=0.99,
                evidence=[
                    f"Mach-O Universal ({fat_label}) magic matched.",
                    f"Fat header declares {declared_arches} architecture slice(s).",
                ],
            )
        return FormatDetection(
            format=BinaryFormat.MACHO_FAT,
            confidence=0.90,
            evidence=[
                f"Mach-O Universal ({fat_label}) magic matched.",
                f"Fat header declares {declared_arches} slice(s), but the table is truncated.",
            ],
        )

    if not is_big_endian_fat:
        return _unknown(
            [
                "Byte-swapped Mach-O Universal magic matched, but the slice count is implausible.",
            ]
        )

    minor, major = struct.unpack(">HH", header[4:8])
    if 45 <= major <= 100:
        return FormatDetection(
            format=BinaryFormat.JAVA_CLASS,
            confidence=0.99,
            evidence=[
                "Java Class magic CA FE BA BE matched.",
                f"Class file version {major}.{minor}.",
            ],
        )

    return _unknown(
        [
            "0xCAFEBABE prefix matched, but neither a plausible Mach-O Universal header nor "
            "a supported Java Class version was found.",
        ]
    )


def _unknown(evidence: list[str]) -> FormatDetection:
    return FormatDetection(format=BinaryFormat.UNKNOWN, confidence=0.0, evidence=evidence)

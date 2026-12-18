"""Regenerate the small synthetic binary fixtures used by the test suite.

Run from the repository root:

    .venv/Scripts/python tests/fixtures/generate_fixtures.py

The fixtures are deliberately tiny and hand-built so their bytes stay stable
and reviewable. They are valid enough for header/metadata parsers, but they are
not runnable programs.
"""

from __future__ import annotations

import struct
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent


def write(relative: str, data: bytes) -> None:
    path = FIXTURES / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def build_elf64_x86_64() -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = struct.pack(
        "<HHIQQQIHHHHHH",
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,
        0x401000,
        0,
        0,
        0,
        64,
        56,
        0,
        64,
        0,
        0,
    )
    return ident + header


def build_elf32_x86() -> bytes:
    ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    header = struct.pack(
        "<HHIIIIIHHHHHH",
        2,  # ET_EXEC
        3,  # EM_386
        1,
        0x8048000,
        0,
        0,
        0,
        52,
        32,
        0,
        40,
        0,
        0,
    )
    return ident + header


def build_elf32_mips_big_endian() -> bytes:
    ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + b"\x00" * 8
    header = struct.pack(
        ">HHIIIIIHHHHHH",
        2,  # ET_EXEC
        8,  # EM_MIPS
        1,
        0x400000,
        0,
        0,
        0,
        52,
        32,
        0,
        40,
        0,
        0,
    )
    return ident + header


def build_pe(pe32_plus: bool) -> bytes:
    optional_size = 240 if pe32_plus else 224
    machine = 0x8664 if pe32_plus else 0x014C
    characteristics = 0x0022 if pe32_plus else 0x0102

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    coff = struct.pack("<HHIIIHH", machine, 0, 0, 0, 0, optional_size, characteristics)
    optional = bytearray(optional_size)

    if pe32_plus:
        struct.pack_into("<HBB", optional, 0, 0x20B, 14, 0)
        struct.pack_into("<III", optional, 4, 0, 0, 0)
        struct.pack_into("<II", optional, 16, 0x1000, 0x1000)
        struct.pack_into("<Q", optional, 24, 0x140000000)
        struct.pack_into("<II", optional, 32, 0x1000, 0x200)
        struct.pack_into("<HHHHHH", optional, 40, 6, 0, 0, 0, 6, 0)
        struct.pack_into("<IIII", optional, 52, 0, 0x2000, 0x200, 0)
        struct.pack_into("<HH", optional, 68, 3, 0x8160)  # console, ASLR/DEP flags
        struct.pack_into("<QQQQ", optional, 72, 0x100000, 0x1000, 0x100000, 0x1000)
        struct.pack_into("<II", optional, 104, 0, 16)
    else:
        struct.pack_into("<HBB", optional, 0, 0x10B, 14, 0)
        struct.pack_into("<III", optional, 4, 0, 0, 0)
        struct.pack_into("<III", optional, 16, 0x1000, 0x1000, 0x2000)
        struct.pack_into("<I", optional, 28, 0x400000)
        struct.pack_into("<II", optional, 32, 0x1000, 0x200)
        struct.pack_into("<HHHHHH", optional, 40, 6, 0, 0, 0, 6, 0)
        struct.pack_into("<IIII", optional, 52, 0, 0x3000, 0x200, 0)
        struct.pack_into("<HH", optional, 68, 2, 0x8140)  # GUI, ASLR/DEP flags
        struct.pack_into("<IIII", optional, 72, 0x100000, 0x1000, 0x100000, 0x1000)
        struct.pack_into("<II", optional, 88, 0, 16)

    raw = bytes(dos) + b"PE\x00\x00" + coff + bytes(optional)
    return raw.ljust(0x200, b"\x00")


def build_pe32_plus() -> bytes:
    return build_pe(pe32_plus=True)


def build_pe32() -> bytes:
    return build_pe(pe32_plus=False)


def build_macho64(cpu_type: int, cpu_subtype: int) -> bytes:
    return struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,  # MH_MAGIC_64 (little-endian on disk)
        cpu_type,
        cpu_subtype,
        2,  # MH_EXECUTE
        0,
        0,
        0,
        0,
    )


def build_macho32_x86() -> bytes:
    return struct.pack(
        "<IIIIIII",
        0xFEEDFACE,  # MH_MAGIC (little-endian on disk)
        7,  # CPU_TYPE_X86
        3,
        2,  # MH_EXECUTE
        0,
        0,
        0,
    )


def build_macho_fat() -> bytes:
    slices = [
        (0x01000007, 3, build_macho64(0x01000007, 3)),  # x86_64
        (0x0100000C, 0, build_macho64(0x0100000C, 0)),  # arm64
    ]
    align = 12
    offset = 0x1000
    header = struct.pack(">II", 0xCAFEBABE, len(slices))
    payloads: list[bytes] = []
    for cpu_type, cpu_subtype, payload in slices:
        header += struct.pack(">IIIII", cpu_type, cpu_subtype, offset, len(payload), align)
        payloads.append(payload)
        offset += 0x1000
    raw = bytearray(header)
    raw.extend(b"\x00" * (0x1000 - len(raw)))
    for payload in payloads:
        raw.extend(payload)
        raw.extend(b"\x00" * (0x1000 - len(payload)))
    return bytes(raw)


def build_java_class() -> bytes:
    return struct.pack(">IHH", 0xCAFEBABE, 0, 52) + b"\x00" * 16


def main() -> None:
    write("elf/sample_elf64_x86_64", build_elf64_x86_64())
    write("elf/sample_elf32_x86", build_elf32_x86())
    write("elf/sample_elf32_mips_be", build_elf32_mips_big_endian())
    write("elf/truncated_elf", b"\x7fELF")
    write("elf/malformed_elf_header", b"\x7fELF" + b"\x00" * 60)

    write("pe/sample_pe32plus_x64.exe", build_pe32_plus())
    write("pe/sample_pe32_x86.exe", build_pe32())
    malformed_pe = bytearray(0x40)
    malformed_pe[0:2] = b"MZ"
    struct.pack_into("<I", malformed_pe, 0x3C, 0x40)
    write("pe/malformed_pe", bytes(malformed_pe) + b"PE\x00\x00" + b"\x00" * 16)

    write("macho/sample_macho64_x86_64", build_macho64(0x01000007, 3))
    write("macho/sample_macho64_arm64", build_macho64(0x0100000C, 0))
    write("macho/sample_macho32_x86", build_macho32_x86())
    write("macho/sample_universal", build_macho_fat())
    write("macho/truncated_macho", b"\xcf\xfa\xed\xfe")

    write("wasm/sample.wasm", b"\x00asm\x01\x00\x00\x00" + b"\x00" * 8)

    write("bytecode/Sample.class", build_java_class())
    write("bytecode/classes.dex", b"dex\n035\x00" + b"\x00" * 16)
    write("bytecode/sample.oat", b"oat\n064\x00" + b"\x00" * 12)

    write("unknown/random.bin", b"RevSolve unknown fixture\x00\x01\x02\x03\xfe\xff")
    write("unknown/empty.bin", b"")
    write("unknown/ambiguous_cafebabe.bin", b"\xca\xfe\xba\xbe")
    write("unknown/mz_only.bin", b"MZ" + b"\x00" * 62)


if __name__ == "__main__":
    main()

"""Static format descriptions used by ``revsolve list`` and reports."""

from __future__ import annotations

from revsolve.core.models import (
    BinaryFormat,
    FormatCategory,
    FormatInfo,
    SupportLevel,
)

_KNOWN_FORMATS: dict[BinaryFormat, FormatInfo] = {
    BinaryFormat.ELF: FormatInfo(
        format=BinaryFormat.ELF,
        display_name="ELF (32/64-bit)",
        category=FormatCategory.NATIVE,
        signature="7F 45 4C 46",
        support_level=SupportLevel.METADATA,
        parser_engine="lief",
        notes="Executable, shared object, relocatable object, and core file headers.",
    ),
    BinaryFormat.PE: FormatInfo(
        format=BinaryFormat.PE,
        display_name="PE32 / PE32+",
        category=FormatCategory.NATIVE,
        signature="4D 5A ... 50 45 00 00",
        support_level=SupportLevel.METADATA,
        parser_engine="lief",
        notes="Windows executables, DLLs, and object files.",
    ),
    BinaryFormat.MACHO: FormatInfo(
        format=BinaryFormat.MACHO,
        display_name="Mach-O (32/64-bit)",
        category=FormatCategory.NATIVE,
        signature="FE ED FA CE / CE FA ED FE / FE ED FA CF / CF FA ED FE",
        support_level=SupportLevel.METADATA,
        parser_engine="lief",
        notes="Single-architecture Apple binaries in either byte order.",
    ),
    BinaryFormat.MACHO_FAT: FormatInfo(
        format=BinaryFormat.MACHO_FAT,
        display_name="Mach-O Universal (Fat)",
        category=FormatCategory.NATIVE,
        signature="CA FE BA BE / BE BA FE CA",
        support_level=SupportLevel.METADATA,
        parser_engine="lief",
        notes="Multi-architecture container with one or more Mach-O slices.",
    ),
    BinaryFormat.JAVA_CLASS: FormatInfo(
        format=BinaryFormat.JAVA_CLASS,
        display_name="Java Class",
        category=FormatCategory.MANAGED,
        signature="CA FE BA BE + version",
        support_level=SupportLevel.IDENTIFICATION,
        notes="Class file major versions 45-100 are recognized; metadata parsing is planned.",
    ),
    BinaryFormat.DEX: FormatInfo(
        format=BinaryFormat.DEX,
        display_name="DEX",
        category=FormatCategory.MANAGED,
        signature="64 65 78 0A + version",
        support_level=SupportLevel.IDENTIFICATION,
        notes="Android Dalvik executable; header parsing is planned for a later milestone.",
    ),
    BinaryFormat.OAT: FormatInfo(
        format=BinaryFormat.OAT,
        display_name="OAT",
        category=FormatCategory.MANAGED,
        signature="6F 61 74 0A",
        support_level=SupportLevel.IDENTIFICATION,
        notes="Android Runtime oat file; header parsing is planned for a later milestone.",
    ),
    BinaryFormat.WASM: FormatInfo(
        format=BinaryFormat.WASM,
        display_name="WebAssembly",
        category=FormatCategory.VIRTUAL_MACHINE,
        signature="00 61 73 6D + version",
        support_level=SupportLevel.IDENTIFICATION,
        notes="WASM modules are identified only; module parsing is planned for a later milestone.",
    ),
    BinaryFormat.UNKNOWN: FormatInfo(
        format=BinaryFormat.UNKNOWN,
        display_name="Unknown / Unrecognized",
        category=FormatCategory.UNKNOWN,
        signature="No known signature",
        support_level=SupportLevel.PLANNED,
        notes="No known format signature matched.",
    ),
}

_RAW_ENTRY = FormatInfo(
    format=None,
    display_name="Raw binary / firmware / memory dump",
    category=FormatCategory.RAW,
    signature="No fixed magic",
    support_level=SupportLevel.PLANNED,
    notes="Requires explicit format and architecture configuration; not supported in v0.1.",
)

_PUBLIC_ORDER: tuple[BinaryFormat | None, ...] = (
    BinaryFormat.ELF,
    BinaryFormat.PE,
    BinaryFormat.MACHO,
    BinaryFormat.MACHO_FAT,
    BinaryFormat.JAVA_CLASS,
    BinaryFormat.DEX,
    BinaryFormat.OAT,
    BinaryFormat.WASM,
    None,
)


def get_format_info(fmt: BinaryFormat) -> FormatInfo:
    return _KNOWN_FORMATS[fmt]


def list_format_infos() -> list[FormatInfo]:
    infos: list[FormatInfo] = []
    for fmt in _PUBLIC_ORDER:
        info = _RAW_ENTRY if fmt is None else _KNOWN_FORMATS[fmt]
        infos.append(info.model_copy(deep=True))
    return infos

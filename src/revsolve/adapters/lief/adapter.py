"""LIEF 1.x adapter for passive ELF, PE, and Mach-O metadata extraction."""

from __future__ import annotations

import importlib
import logging
import warnings
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

from pydantic import JsonValue

from revsolve.core.config import DEFAULT_MAX_PARSE_BYTES
from revsolve.core.models import (
    Architecture,
    BinaryFormat,
    Bitness,
    Endianness,
    EngineCapability,
    EngineOperation,
    FormatDetection,
    ParsedMetadata,
    ParserStatus,
)

logger = logging.getLogger(__name__)

ENGINE_NAME = "lief"
SUPPORTED_FORMATS: tuple[BinaryFormat, ...] = (
    BinaryFormat.ELF,
    BinaryFormat.PE,
    BinaryFormat.MACHO,
    BinaryFormat.MACHO_FAT,
)
SUPPORTED_ARCHITECTURES: tuple[Architecture, ...] = (
    Architecture.X86,
    Architecture.X86_64,
    Architecture.ARM,
    Architecture.AARCH64,
    Architecture.MIPS,
    Architecture.POWERPC,
    Architecture.RISCV,
)

_ELF_ARCHITECTURES: dict[str, Architecture] = {
    "I386": Architecture.X86,
    "X86_64": Architecture.X86_64,
    "ARM": Architecture.ARM,
    "AARCH64": Architecture.AARCH64,
    "MIPS": Architecture.MIPS,
    "MIPS_X": Architecture.MIPS,
    "MIPS_RS3_LE": Architecture.MIPS,
    "PPC": Architecture.POWERPC,
    "PPC64": Architecture.POWERPC,
    "RISCV": Architecture.RISCV,
}
_PE_ARCHITECTURES: dict[str, Architecture] = {
    "I386": Architecture.X86,
    "AMD64": Architecture.X86_64,
    "ARM": Architecture.ARM,
    "ARMNT": Architecture.ARM,
    "THUMB": Architecture.ARM,
    "ARM64": Architecture.AARCH64,
    "ARM64EC": Architecture.AARCH64,
    "ARM64X": Architecture.AARCH64,
    "MIPS16": Architecture.MIPS,
    "MIPSFPU": Architecture.MIPS,
    "MIPSFPU16": Architecture.MIPS,
    "R4000": Architecture.MIPS,
    "WCEMIPSV2": Architecture.MIPS,
    "POWERPC": Architecture.POWERPC,
    "POWERPCFP": Architecture.POWERPC,
    "POWERPCBE": Architecture.POWERPC,
    "RISCV32": Architecture.RISCV,
    "RISCV64": Architecture.RISCV,
    "RISCV128": Architecture.RISCV,
}
_MACHO_ARCHITECTURES: dict[str, Architecture] = {
    "X86": Architecture.X86,
    "X86_64": Architecture.X86_64,
    "ARM": Architecture.ARM,
    "ARM64": Architecture.AARCH64,
    "MIPS": Architecture.MIPS,
    "POWERPC": Architecture.POWERPC,
    "POWERPC64": Architecture.POWERPC,
}

_ELF_PLATFORMS: dict[str, str] = {
    "LINUX": "Linux",
    "C6000_LINUX": "Linux (C6000)",
    "FREEBSD": "FreeBSD",
    "NETBSD": "NetBSD",
    "OPENBSD": "OpenBSD",
    "SOLARIS": "Solaris",
    "AIX": "AIX",
    "HPUX": "HP-UX",
    "IRIX": "IRIX",
    "HURD": "GNU Hurd",
    "TRU64": "Tru64 UNIX",
    "OPENVMS": "OpenVMS",
    "SYSTEMV": "Unix (System V ABI)",
    "ARM": "Unix (ARM ABI)",
    "CLOUDABI": "CloudABI",
    "AMDGPU_HSA": "AMDGPU HSA",
}

_ELF_FILE_TYPES: dict[str, str] = {
    "EXEC": "Executable",
    "DYN": "Shared object",
    "REL": "Relocatable object",
    "CORE": "Core file",
}

_PE_PLATFORMS: dict[str, str] = {
    "WINDOWS_GUI": "Windows",
    "WINDOWS_CUI": "Windows",
    "WINDOWS_CE_GUI": "Windows",
    "NATIVE": "Windows",
    "NATIVE_WINDOWS": "Windows",
    "WINDOWS_BOOT_APPLICATION": "Windows",
    "EFI_APPLICATION": "UEFI",
    "EFI_BOOT_SERVICE_DRIVER": "UEFI",
    "EFI_RUNTIME_DRIVER": "UEFI",
    "EFI_ROM": "UEFI",
    "POSIX_CUI": "POSIX",
    "XBOX": "Xbox",
    "XBOX_CODE_CATALOG": "Xbox",
    "OS2_CUI": "OS/2",
}
_PE_SUBSYSTEM_LABELS: dict[str, str] = {
    "WINDOWS_CUI": "console",
    "WINDOWS_GUI": "GUI",
    "NATIVE": "native",
    "NATIVE_WINDOWS": "native Windows",
    "WINDOWS_CE_GUI": "Windows CE GUI",
    "WINDOWS_BOOT_APPLICATION": "Windows boot",
    "EFI_APPLICATION": "EFI application",
    "EFI_BOOT_SERVICE_DRIVER": "EFI boot service driver",
    "EFI_RUNTIME_DRIVER": "EFI runtime driver",
    "EFI_ROM": "EFI ROM",
    "POSIX_CUI": "POSIX console",
    "XBOX": "Xbox",
    "XBOX_CODE_CATALOG": "Xbox code catalog",
    "OS2_CUI": "OS/2 console",
}

_MACHO_FILE_TYPES: dict[str, str] = {
    "EXECUTE": "Executable",
    "DYLIB": "Dynamic library",
    "BUNDLE": "Bundle",
    "OBJECT": "Object file",
    "CORE": "Core file",
    "DYLINKER": "Dynamic linker",
    "DYLIB_STUB": "Dynamic library stub",
    "DSYM": "Debug symbols",
    "KEXT_BUNDLE": "Kernel extension",
    "FILESET": "Fileset",
    "PRELOAD": "Preload executable",
    "FVMLIB": "Fixed VM library",
    "GPU_EXECUTE": "GPU executable",
    "GPU_DYLIB": "GPU dynamic library",
}
_MACHO_PLATFORMS: dict[str, str] = {
    "MACOS": "macOS",
    "IOS": "iOS",
    "IOS_SIMULATOR": "iOS Simulator",
    "TVOS": "tvOS",
    "TVOS_SIMULATOR": "tvOS Simulator",
    "WATCHOS": "watchOS",
    "WATCHOS_SIMULATOR": "watchOS Simulator",
    "VISIONOS": "visionOS",
    "VISIONOS_SIMULATOR": "visionOS Simulator",
    "BRIDGEOS": "bridgeOS",
    "DRIVERKIT": "DriverKit",
    "MAC_CATALYST": "Mac Catalyst",
}


@lru_cache(maxsize=1)
def load_lief() -> Any | None:
    """Import LIEF lazily so base CLI commands work without the optional extra."""

    try:
        module = importlib.import_module("lief")
    except ImportError:
        return None
    try:
        module.logging.disable()
    except Exception:  # pragma: no cover - defensive against LIEF logging API changes
        logger.debug("Could not disable LIEF logging", exc_info=True)
    return module


def lief_available() -> bool:
    return load_lief() is not None


def lief_version() -> str | None:
    module = load_lief()
    if module is None:
        return None
    version = getattr(module, "__version__", None)
    return str(version) if version else None


class LiefAdapter:
    """MetadataAdapter implementation backed by LIEF 1.x."""

    def __init__(self, *, max_parse_bytes: int = DEFAULT_MAX_PARSE_BYTES) -> None:
        self._max_parse_bytes = max_parse_bytes

    @property
    def name(self) -> str:
        return ENGINE_NAME

    def capability(self) -> EngineCapability:
        module = load_lief()
        limitations = [
            "Only passive metadata parsing is integrated in RevSolve v0.1 "
            "(symbols, disassembly, and decompilation are not implemented).",
        ]
        if module is None:
            limitations.insert(
                0,
                "LIEF is not installed; ELF/PE/Mach-O metadata parsing is disabled. "
                'Install with: pip install "revsolve[analysis]"',
            )
        return EngineCapability(
            engine_name=self.name,
            supported_formats=list(SUPPORTED_FORMATS),
            supported_architectures=list(SUPPORTED_ARCHITECTURES),
            available=module is not None,
            version=lief_version(),
            capabilities=[EngineOperation.METADATA],
            limitations=limitations,
        )

    def parse(
        self,
        path: Path,
        detection: FormatDetection,
        max_parse_bytes: int | None = None,
    ) -> ParsedMetadata:
        module = load_lief()
        if module is None:
            return ParsedMetadata(
                parser_status=ParserStatus.UNAVAILABLE,
                warnings=["LIEF is not installed; metadata parsing was skipped."],
            )

        limit = self._max_parse_bytes if max_parse_bytes is None else max_parse_bytes
        try:
            size = path.stat().st_size
        except OSError as exc:
            return ParsedMetadata(
                parser_status=ParserStatus.FAILED,
                warnings=[f"Could not read file size before LIEF parsing: {exc}"],
            )
        if size > limit:
            return ParsedMetadata(
                parser_status=ParserStatus.SKIPPED,
                warnings=[
                    f"File size ({size} bytes) exceeds the metadata parsing limit "
                    f"({limit} bytes, REVSOLVE_MAX_PARSE_BYTES); LIEF parsing was skipped."
                ],
            )

        try:
            # LIEF's nanobind bindings emit RuntimeWarning for invalid enum bytes in
            # malformed headers. Incomplete metadata is reported via parser_status.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                if detection.format is BinaryFormat.MACHO_FAT:
                    return self._parse_fat_macho(module, path)
                return self._parse_native(module, path, detection.format)
        except Exception as exc:
            logger.debug("LIEF raised while parsing %s", path, exc_info=True)
            return ParsedMetadata(
                parser_status=ParserStatus.FAILED,
                warnings=[
                    f"LIEF could not parse the {detection.format.value} file: "
                    f"{type(exc).__name__}: {exc}"
                ],
            )

    def _parse_native(self, module: Any, path: Path, detected: BinaryFormat) -> ParsedMetadata:
        binary = module.parse(str(path))
        if binary is None:
            return _failed(
                f"LIEF returned no binary object for this {detected.value} file "
                "(malformed or truncated header)."
            )
        if detected is BinaryFormat.ELF and isinstance(binary, module.ELF.Binary):
            return _from_elf(binary)
        if detected is BinaryFormat.PE and isinstance(binary, module.PE.Binary):
            return _from_pe(module, binary)
        if detected is BinaryFormat.MACHO and isinstance(binary, module.MachO.Binary):
            return _from_macho(binary, path)
        return _failed(
            f"LIEF returned unexpected object type {type(binary).__name__} "
            f"for detected {detected.value} format."
        )

    def _parse_fat_macho(self, module: Any, path: Path) -> ParsedMetadata:
        fat = module.MachO.parse(str(path))
        if fat is None:
            return _failed(
                "LIEF returned no Mach-O object for this Mach-O Universal file "
                "(malformed or truncated header)."
            )
        slices: list[ParsedMetadata] = []
        for binary in fat:
            slices.append(_from_macho(binary, path))

        if not slices:
            return _failed("Mach-O Universal container has no parseable architecture slices.")

        warnings: list[str] = []
        mapped_architectures: list[Architecture] = []
        slice_details: list[JsonValue] = []
        for index, result in enumerate(slices):
            for warning in result.warnings:
                warnings.append(f"Slice {index + 1}: {warning}")
            if result.architecture is not Architecture.UNKNOWN:
                mapped_architectures.append(result.architecture)
            else:
                warnings.append(
                    f"Slice {index + 1}: CPU type is not mapped to a supported architecture."
                )
            _append_json(
                slice_details,
                {
                    "index": index,
                    "architecture": result.architecture.value,
                    "bitness": result.bitness,
                    "endianness": result.endianness.value,
                    "file_type": result.file_type,
                    "entrypoint": result.metadata.get("entrypoint"),
                },
            )

        unique_architectures = list(dict.fromkeys(mapped_architectures))
        architecture = (
            unique_architectures[0]
            if len(unique_architectures) == 1 and len(mapped_architectures) == len(slices)
            else Architecture.UNKNOWN
        )

        bitness_values = {result.bitness for result in slices}
        bitness: Bitness | None = next(iter(bitness_values)) if len(bitness_values) == 1 else None
        if None in bitness_values:
            bitness = None

        endian_values = {result.endianness for result in slices}
        endianness = (
            next(iter(endian_values))
            if len(endian_values) == 1 and Endianness.UNKNOWN not in endian_values
            else Endianness.UNKNOWN
        )

        platform_values = {result.platform for result in slices if result.platform}
        platform = next(iter(platform_values)) if len(platform_values) == 1 else None

        slice_word = "slice" if len(slices) == 1 else "slices"
        metadata: dict[str, JsonValue] = {
            "slice_count": len(slices),
            "slices": slice_details,
        }
        has_unmapped = any(r.architecture is Architecture.UNKNOWN for r in slices)
        return ParsedMetadata(
            architecture=architecture,
            architectures=unique_architectures,
            bitness=bitness,
            endianness=endianness,
            platform=platform,
            file_type=f"Universal binary ({len(slices)} {slice_word})",
            metadata=metadata,
            parser_status=ParserStatus.PARTIAL if has_unmapped else ParserStatus.PARSED,
            warnings=warnings,
        )


def _failed(message: str) -> ParsedMetadata:
    return ParsedMetadata(parser_status=ParserStatus.FAILED, warnings=[message])


def _append_json(container: list[JsonValue], value: Any) -> None:
    container.append(cast(JsonValue, value))


def _enum_name(value: Any) -> str:
    return str(getattr(value, "name", str(value)))


def _lief_bool(obj: Any, attr: str) -> bool | None:
    try:
        value = getattr(obj, attr)
        if callable(value):
            value = value()
        return bool(value)
    except Exception:
        return None


def _read_prefix(path: Path, offset: int, size: int = 4) -> bytes:
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            return handle.read(size)
    except OSError:
        return b""


def _macho_endianness(path: Path, offset: int) -> Endianness:
    magic = _read_prefix(path, offset, 4)
    if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return Endianness.LITTLE
    if magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        return Endianness.BIG
    return Endianness.UNKNOWN


def _from_elf(binary: Any) -> ParsedMetadata:
    header = binary.header
    class_name = _enum_name(header.identity_class)
    data_name = _enum_name(header.identity_data)
    machine_name = _enum_name(header.machine_type)
    file_type_name = _enum_name(header.file_type)

    if (
        class_name not in {"ELF32", "ELF64"}
        or data_name not in {"LSB", "MSB"}
        or machine_name in {"NONE", "UNKNOWN"}
        or file_type_name in {"NONE", "UNKNOWN"}
    ):
        return ParsedMetadata(
            parser_status=ParserStatus.PARTIAL,
            warnings=[
                "ELF header is incomplete or malformed; LIEF could not read consistent "
                "class, data encoding, machine, and file type fields."
            ],
        )

    architecture = _ELF_ARCHITECTURES.get(machine_name, Architecture.UNKNOWN)
    warnings: list[str] = []
    if architecture is Architecture.UNKNOWN:
        warnings.append(
            f"ELF machine type {machine_name!r} is not mapped to a RevSolve architecture."
        )

    bitness: Bitness = 64 if class_name == "ELF64" else 32
    endianness = Endianness.LITTLE if data_name == "LSB" else Endianness.BIG

    os_abi_name = _enum_name(header.identity_os_abi)
    is_android = _lief_bool(binary, "is_targeting_android")
    platform = "Android" if is_android else _ELF_PLATFORMS.get(os_abi_name)

    is_pie = bool(_lief_bool(binary, "is_pie"))
    if file_type_name == "DYN" and is_pie:
        file_type = "Position-independent executable (PIE)"
    else:
        file_type = _ELF_FILE_TYPES.get(file_type_name, file_type_name.title())

    metadata: dict[str, JsonValue] = {
        "elf_class": class_name,
        "os_abi": os_abi_name,
        "entrypoint": hex(int(binary.entrypoint)),
        "is_pie": is_pie,
        "section_count": len(list(binary.sections)),
        "segment_count": len(list(binary.segments)),
        "imported_function_count": len(list(binary.imported_functions)),
        "exported_function_count": len(list(binary.exported_functions)),
    }
    libraries = [str(library) for library in binary.libraries]
    if libraries:
        metadata["libraries"] = cast(JsonValue, libraries)
    if _lief_bool(binary, "has_interpreter"):
        interpreter = str(binary.interpreter)
        if interpreter:
            metadata["interpreter"] = interpreter

    return ParsedMetadata(
        architecture=architecture,
        architectures=[architecture] if architecture is not Architecture.UNKNOWN else [],
        bitness=bitness,
        endianness=endianness,
        platform=platform,
        file_type=file_type,
        metadata=metadata,
        parser_status=ParserStatus.PARTIAL if warnings else ParserStatus.PARSED,
        warnings=warnings,
    )


def _from_pe(module: Any, binary: Any) -> ParsedMetadata:
    header = binary.header
    optional = binary.optional_header
    machine_name = _enum_name(header.machine)
    pe_type_name = _enum_name(optional.magic)
    subsystem_name = _enum_name(optional.subsystem)

    warnings: list[str] = []
    architecture = _PE_ARCHITECTURES.get(machine_name, Architecture.UNKNOWN)
    if architecture is Architecture.UNKNOWN:
        warnings.append(
            f"PE machine type {machine_name!r} is not mapped to a RevSolve architecture."
        )

    if pe_type_name == "PE32_PLUS":
        bitness: Bitness | None = 64
        pe_label = "PE32+"
    elif pe_type_name == "PE32":
        bitness = 32
        pe_label = "PE32"
    else:
        bitness = None
        pe_label = "PE image"
        warnings.append(f"PE optional header magic {pe_type_name!r} is not recognized.")

    subsystem_label = _PE_SUBSYSTEM_LABELS.get(subsystem_name)
    try:
        is_dll: bool | None = bool(header.has_characteristic(module.PE.Header.CHARACTERISTICS.DLL))
    except Exception:
        is_dll = None

    if is_dll is True:
        kind = "DLL"
    elif is_dll is False:
        kind = "executable"
    else:
        kind = "image"
    file_type = f"{pe_label} {kind}"
    if subsystem_label:
        file_type += f" ({subsystem_label} subsystem)"

    metadata: dict[str, JsonValue] = {
        "pe_type": pe_type_name,
        "machine_type": machine_name,
        "subsystem": subsystem_name,
        "entrypoint": hex(int(binary.entrypoint)),
        "entrypoint_rva": hex(int(optional.addressof_entrypoint)),
        "image_base": hex(int(binary.imagebase)),
        "section_count": len(list(binary.sections)),
        "import_count": len(list(binary.imports)),
        "export_count": len(list(binary.exported_functions)),
    }
    if is_dll is not None:
        metadata["is_dll"] = is_dll

    imported_libraries = [str(entry.name) for entry in binary.imports]
    if imported_libraries:
        metadata["imported_libraries"] = cast(JsonValue, imported_libraries)

    for key, attr in (
        ("has_resources", "has_resources"),
        ("has_signatures", "has_signatures"),
        ("has_tls", "has_tls"),
        ("has_relocations", "has_relocations"),
    ):
        value = _lief_bool(binary, attr)
        if value is not None:
            metadata[key] = value

    if machine_name in {"NONE", "UNKNOWN"} or pe_type_name not in {"PE32", "PE32_PLUS"}:
        return ParsedMetadata(
            parser_status=ParserStatus.PARTIAL,
            warnings=warnings
            or ["PE header is incomplete; machine type or optional header magic is missing."],
        )

    return ParsedMetadata(
        architecture=architecture,
        architectures=[architecture] if architecture is not Architecture.UNKNOWN else [],
        bitness=bitness,
        endianness=Endianness.LITTLE,
        platform=_PE_PLATFORMS.get(subsystem_name),
        file_type=file_type,
        metadata=metadata,
        parser_status=ParserStatus.PARTIAL if warnings else ParserStatus.PARSED,
        warnings=warnings,
    )


def _from_macho(binary: Any, path: Path) -> ParsedMetadata:
    header = binary.header
    cpu_name = _enum_name(header.cpu_type)
    file_type_name = _enum_name(header.file_type)

    if cpu_name in {"ANY", "UNKNOWN"} or file_type_name == "UNKNOWN":
        return ParsedMetadata(
            parser_status=ParserStatus.PARTIAL,
            warnings=[
                "Mach-O header is incomplete or malformed; CPU type or file type is missing."
            ],
        )

    warnings: list[str] = []
    architecture = _MACHO_ARCHITECTURES.get(cpu_name, Architecture.UNKNOWN)
    if architecture is Architecture.UNKNOWN:
        warnings.append(f"Mach-O CPU type {cpu_name!r} is not mapped to a RevSolve architecture.")

    is_64 = bool(_lief_bool(header, "is_64bit"))
    bitness: Bitness = 64 if is_64 else 32
    offset = int(getattr(binary, "fat_offset", 0) or 0)
    endianness = _macho_endianness(path, offset)

    platform = "Apple (Mach-O)"
    build_version = None
    try:
        build_version = binary.build_version
    except Exception:
        build_version = None
    if build_version is not None:
        mapped_platform = _MACHO_PLATFORMS.get(_enum_name(build_version.platform))
        if mapped_platform:
            platform = mapped_platform

    file_type = _MACHO_FILE_TYPES.get(file_type_name, file_type_name.title())

    metadata: dict[str, JsonValue] = {
        "cpu_type": cpu_name,
        "file_type": file_type_name,
        "entrypoint": hex(int(binary.entrypoint)),
        "section_count": len(list(binary.sections)),
        "segment_count": len(list(binary.segments)),
        "dylib_count": len(list(binary.libraries)),
        "imported_function_count": len(list(binary.imported_functions)),
        "exported_function_count": len(list(binary.exported_functions)),
    }
    libraries = [str(library) for library in binary.libraries]
    if libraries:
        metadata["libraries"] = cast(JsonValue, libraries)

    return ParsedMetadata(
        architecture=architecture,
        architectures=[architecture] if architecture is not Architecture.UNKNOWN else [],
        bitness=bitness,
        endianness=endianness,
        platform=platform,
        file_type=file_type,
        metadata=metadata,
        parser_status=ParserStatus.PARTIAL if warnings else ParserStatus.PARSED,
        warnings=warnings,
    )

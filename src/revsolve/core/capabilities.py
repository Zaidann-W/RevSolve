"""Engine adapter contracts and capability matching rules."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from revsolve.core.models import (
    Architecture,
    BinaryFormat,
    EngineCapability,
    EngineOperation,
    FormatDetection,
    ParsedMetadata,
)

_ENGINE_DISPLAY_NAMES: dict[str, str] = {
    "lief": "LIEF",
    "ghidra": "Ghidra",
    "rizin": "Rizin",
    "capstone": "Capstone",
    "angr": "angr",
    "gdb": "GDB",
}


def engine_display_name(engine_name: str) -> str:
    return _ENGINE_DISPLAY_NAMES.get(engine_name.lower(), engine_name)


class EngineAdapter(Protocol):
    """Minimal contract every engine adapter exposes to the capability registry."""

    @property
    def name(self) -> str: ...

    def capability(self) -> EngineCapability: ...


class MetadataAdapter(EngineAdapter, Protocol):
    """Adapter contract for passive binary metadata extraction."""

    def parse(
        self,
        path: Path,
        detection: FormatDetection,
        max_parse_bytes: int,
    ) -> ParsedMetadata: ...


def capability_supports(
    capability: EngineCapability,
    operation: EngineOperation,
    binary_format: BinaryFormat,
    architecture: Architecture | None = None,
) -> bool:
    """Return True only when an installed engine explicitly declares support."""

    if not capability.available:
        return False
    if operation not in capability.capabilities:
        return False
    if binary_format not in capability.supported_formats:
        return False
    if architecture is None or architecture is Architecture.UNKNOWN:
        return True
    if not capability.supported_architectures:
        return True
    return architecture in capability.supported_architectures

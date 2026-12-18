"""Tests for the capability-based engine registry."""

from __future__ import annotations

from pathlib import Path

import pytest

from revsolve.core.capabilities import capability_supports, engine_display_name
from revsolve.core.models import (
    Architecture,
    BinaryFormat,
    EngineCapability,
    EngineOperation,
    FormatDetection,
    ParsedMetadata,
)
from revsolve.core.registry import EngineRegistry


def _capability(**overrides: object) -> EngineCapability:
    data: dict[str, object] = {
        "engine_name": "fake",
        "supported_formats": [BinaryFormat.ELF],
        "supported_architectures": [Architecture.X86_64],
        "available": True,
        "capabilities": [EngineOperation.METADATA],
    }
    data.update(overrides)
    return EngineCapability.model_validate(data)


class _FakeMetadataAdapter:
    def __init__(self, name: str = "fake", capability: EngineCapability | None = None) -> None:
        self._name = name
        self._capability = capability or _capability(engine_name=name)

    @property
    def name(self) -> str:
        return self._name

    def capability(self) -> EngineCapability:
        return self._capability

    def parse(
        self,
        path: Path,
        detection: FormatDetection,
        max_parse_bytes: int,
    ) -> ParsedMetadata:
        del path, detection, max_parse_bytes
        return ParsedMetadata()


def test_capability_supports_requires_available() -> None:
    assert capability_supports(
        _capability(), EngineOperation.METADATA, BinaryFormat.ELF, Architecture.X86_64
    )
    assert not capability_supports(
        _capability(available=False),
        EngineOperation.METADATA,
        BinaryFormat.ELF,
        Architecture.X86_64,
    )


def test_capability_supports_requires_declared_operation_and_format() -> None:
    base = _capability()
    assert not capability_supports(base, EngineOperation.DISASSEMBLY, BinaryFormat.ELF)
    assert not capability_supports(base, EngineOperation.METADATA, BinaryFormat.PE)
    empty_ops = _capability(capabilities=[])
    assert not capability_supports(empty_ops, EngineOperation.METADATA, BinaryFormat.ELF)


def test_capability_supports_architecture_rules() -> None:
    base = _capability()
    assert capability_supports(
        base, EngineOperation.METADATA, BinaryFormat.ELF, Architecture.X86_64
    )
    assert not capability_supports(
        base, EngineOperation.METADATA, BinaryFormat.ELF, Architecture.ARM
    )
    assert capability_supports(
        base, EngineOperation.METADATA, BinaryFormat.ELF, Architecture.UNKNOWN
    )
    assert capability_supports(base, EngineOperation.METADATA, BinaryFormat.ELF, None)

    no_arch_restriction = _capability(supported_architectures=[])
    assert capability_supports(
        no_arch_restriction, EngineOperation.METADATA, BinaryFormat.ELF, Architecture.MIPS
    )


def test_registry_register_and_get_capability() -> None:
    registry = EngineRegistry()
    registry.register_capability(_capability(engine_name="alpha"))
    loaded = registry.get_capability("alpha")
    assert loaded is not None
    assert loaded.engine_name == "alpha"
    assert registry.get_capability("missing") is None


def test_registry_rejects_duplicate_engine() -> None:
    registry = EngineRegistry()
    registry.register_capability(_capability(engine_name="alpha"))
    with pytest.raises(ValueError, match="already registered"):
        registry.register_capability(_capability(engine_name="alpha"))


def test_registry_returns_copies_not_internal_state() -> None:
    registry = EngineRegistry()
    registry.register_capability(_capability(engine_name="alpha"))
    loaded = registry.get_capability("alpha")
    assert loaded is not None
    loaded.available = False
    assert registry.get_capability("alpha").available is True  # type: ignore[union-attr]

    listed = registry.capabilities()
    listed.clear()
    assert len(registry.capabilities()) == 1


def test_registry_selects_only_compatible_engines() -> None:
    registry = EngineRegistry()
    registry.register_capability(_capability(engine_name="disabled", available=False))
    registry.register_capability(_capability(engine_name="wrong-arch"))
    registry.register_capability(
        _capability(
            engine_name="matching",
            supported_architectures=[Architecture.X86_64, Architecture.AARCH64],
        )
    )
    selected = registry.select(EngineOperation.METADATA, BinaryFormat.ELF, Architecture.AARCH64)
    assert selected is not None
    assert selected.engine_name == "matching"
    compatible = registry.compatible_capabilities(
        EngineOperation.METADATA, BinaryFormat.ELF, Architecture.AARCH64
    )
    assert [item.engine_name for item in compatible] == ["matching"]
    assert registry.select(EngineOperation.DISASSEMBLY, BinaryFormat.ELF) is None


def test_unimplemented_external_engine_is_never_selected() -> None:
    registry = EngineRegistry()
    registry.register_capability(
        EngineCapability(
            engine_name="ghidra",
            supported_formats=[BinaryFormat.ELF, BinaryFormat.PE],
            supported_architectures=[Architecture.X86_64],
            available=True,
            version="11.0",
            capabilities=[],
            limitations=["Adapter not implemented in RevSolve v0.1."],
        )
    )
    assert registry.select(EngineOperation.METADATA, BinaryFormat.ELF) is None
    assert registry.select_metadata_adapter(BinaryFormat.ELF) is None


def test_registry_metadata_adapter_selection() -> None:
    registry = EngineRegistry()
    adapter = _FakeMetadataAdapter("fake")
    registry.register_metadata_adapter(adapter)
    assert registry.select_metadata_adapter(BinaryFormat.ELF) is adapter
    assert registry.select_metadata_adapter(BinaryFormat.PE) is None
    with pytest.raises(ValueError, match="already registered"):
        registry.register_metadata_adapter(adapter)


def test_registry_rejects_mismatched_adapter_and_capability_names() -> None:
    registry = EngineRegistry()
    adapter = _FakeMetadataAdapter("fake", _capability(engine_name="other"))
    with pytest.raises(ValueError, match="does not match"):
        registry.register_metadata_adapter(adapter)
    assert registry.capabilities() == []


def test_registry_metadata_adapter_respects_architecture() -> None:
    registry = EngineRegistry()
    registry.register_metadata_adapter(_FakeMetadataAdapter("fake"))
    assert registry.select_metadata_adapter(BinaryFormat.ELF, Architecture.X86_64) is not None
    assert registry.select_metadata_adapter(BinaryFormat.ELF, Architecture.ARM) is None
    assert registry.select_metadata_adapter(BinaryFormat.ELF, Architecture.UNKNOWN) is not None


def test_engine_display_names() -> None:
    assert engine_display_name("lief") == "LIEF"
    assert engine_display_name("ghidra") == "Ghidra"
    assert engine_display_name("custom") == "custom"

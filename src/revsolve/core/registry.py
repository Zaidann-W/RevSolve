"""Capability-based engine registry."""

from __future__ import annotations

from revsolve.core.capabilities import MetadataAdapter, capability_supports
from revsolve.core.models import (
    Architecture,
    BinaryFormat,
    EngineCapability,
    EngineOperation,
)


class EngineRegistry:
    """Registers engine capabilities and selects only compatible installed adapters."""

    def __init__(self) -> None:
        self._capabilities: dict[str, EngineCapability] = {}
        self._metadata_adapters: dict[str, MetadataAdapter] = {}

    def register_capability(self, capability: EngineCapability) -> None:
        if capability.engine_name in self._capabilities:
            raise ValueError(f"Engine already registered: {capability.engine_name}")
        self._capabilities[capability.engine_name] = capability.model_copy(deep=True)

    def register_metadata_adapter(self, adapter: MetadataAdapter) -> None:
        if adapter.name in self._capabilities:
            raise ValueError(f"Engine already registered: {adapter.name}")
        capability = adapter.capability()
        if capability.engine_name != adapter.name:
            raise ValueError(
                f"Adapter name {adapter.name!r} does not match capability engine name "
                f"{capability.engine_name!r}."
            )
        self.register_capability(capability)
        self._metadata_adapters[adapter.name] = adapter

    def capabilities(self) -> list[EngineCapability]:
        return [capability.model_copy(deep=True) for capability in self._capabilities.values()]

    def get_capability(self, engine_name: str) -> EngineCapability | None:
        capability = self._capabilities.get(engine_name)
        return capability.model_copy(deep=True) if capability is not None else None

    def compatible_capabilities(
        self,
        operation: EngineOperation,
        binary_format: BinaryFormat,
        architecture: Architecture | None = None,
    ) -> list[EngineCapability]:
        return [
            capability.model_copy(deep=True)
            for capability in self._capabilities.values()
            if capability_supports(capability, operation, binary_format, architecture)
        ]

    def select(
        self,
        operation: EngineOperation,
        binary_format: BinaryFormat,
        architecture: Architecture | None = None,
    ) -> EngineCapability | None:
        compatible = self.compatible_capabilities(operation, binary_format, architecture)
        return compatible[0] if compatible else None

    def select_metadata_adapter(
        self,
        binary_format: BinaryFormat,
        architecture: Architecture | None = None,
    ) -> MetadataAdapter | None:
        for name, capability in self._capabilities.items():
            if capability_supports(
                capability, EngineOperation.METADATA, binary_format, architecture
            ):
                adapter = self._metadata_adapters.get(name)
                if adapter is not None:
                    return adapter
        return None

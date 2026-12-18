"""Composition root: wires concrete adapters into the capability registry."""

from __future__ import annotations

from revsolve.adapters.external import probe_external_engines
from revsolve.adapters.lief import LiefAdapter
from revsolve.core.config import AppConfig
from revsolve.core.orchestrator import Orchestrator
from revsolve.core.registry import EngineRegistry


def build_registry(config: AppConfig) -> EngineRegistry:
    registry = EngineRegistry()
    registry.register_metadata_adapter(LiefAdapter(max_parse_bytes=config.max_parse_bytes))
    for capability in probe_external_engines(config):
        registry.register_capability(capability)
    return registry


def build_orchestrator(config: AppConfig) -> Orchestrator:
    return Orchestrator(config=config, registry=build_registry(config))

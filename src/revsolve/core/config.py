"""Runtime configuration and logging setup."""

from __future__ import annotations

import logging
import math
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass

from revsolve.core.errors import ConfigError

DEFAULT_MAX_PARSE_BYTES = 256 * 1024 * 1024
DEFAULT_TOOL_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_TOOL_OUTPUT_BYTES = 64 * 1024

VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Process-level limits. All values come from safe defaults or environment variables."""

    max_parse_bytes: int = DEFAULT_MAX_PARSE_BYTES
    tool_timeout_seconds: float = DEFAULT_TOOL_TIMEOUT_SECONDS
    max_tool_output_bytes: int = DEFAULT_MAX_TOOL_OUTPUT_BYTES

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> AppConfig:
        values = os.environ if env is None else env
        return cls(
            max_parse_bytes=_env_positive_int(
                values, "REVSOLVE_MAX_PARSE_BYTES", DEFAULT_MAX_PARSE_BYTES
            ),
            tool_timeout_seconds=_env_positive_float(
                values, "REVSOLVE_TOOL_TIMEOUT_SECONDS", DEFAULT_TOOL_TIMEOUT_SECONDS
            ),
            max_tool_output_bytes=_env_positive_int(
                values, "REVSOLVE_MAX_TOOL_OUTPUT_BYTES", DEFAULT_MAX_TOOL_OUTPUT_BYTES
            ),
        )


def _env_positive_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a positive integer, got {raw!r}.") from exc
    if value <= 0:
        raise ConfigError(f"{name} must be greater than zero, got {value}.")
    return value


def _env_positive_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a positive number, got {raw!r}.") from exc
    if not math.isfinite(value) or value <= 0:
        raise ConfigError(f"{name} must be a finite number greater than zero, got {raw}.")
    return value


def configure_logging(level: str | None = None) -> str:
    """Configure stderr logging and return the effective level name."""

    chosen = (level or os.environ.get("REVSOLVE_LOG_LEVEL", "WARNING")).upper()
    if chosen not in VALID_LOG_LEVELS:
        chosen = "WARNING"
    logging.basicConfig(
        level=chosen,
        format=LOG_FORMAT,
        stream=sys.stderr,
        force=True,
    )
    return chosen

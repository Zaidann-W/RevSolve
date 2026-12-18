"""Tests for environment-driven configuration and logging."""

from __future__ import annotations

import logging

import pytest

from revsolve.core.config import (
    DEFAULT_MAX_PARSE_BYTES,
    DEFAULT_MAX_TOOL_OUTPUT_BYTES,
    DEFAULT_TOOL_TIMEOUT_SECONDS,
    AppConfig,
    configure_logging,
)
from revsolve.core.errors import ConfigError


def test_defaults_when_env_empty() -> None:
    config = AppConfig.from_env({})
    assert config.max_parse_bytes == DEFAULT_MAX_PARSE_BYTES
    assert config.tool_timeout_seconds == DEFAULT_TOOL_TIMEOUT_SECONDS
    assert config.max_tool_output_bytes == DEFAULT_MAX_TOOL_OUTPUT_BYTES


def test_blank_env_values_fall_back_to_defaults() -> None:
    config = AppConfig.from_env(
        {
            "REVSOLVE_MAX_PARSE_BYTES": "  ",
            "REVSOLVE_TOOL_TIMEOUT_SECONDS": "",
            "REVSOLVE_MAX_TOOL_OUTPUT_BYTES": "\t",
        }
    )
    assert config.max_parse_bytes == DEFAULT_MAX_PARSE_BYTES
    assert config.tool_timeout_seconds == DEFAULT_TOOL_TIMEOUT_SECONDS
    assert config.max_tool_output_bytes == DEFAULT_MAX_TOOL_OUTPUT_BYTES


def test_custom_env_values() -> None:
    config = AppConfig.from_env(
        {
            "REVSOLVE_MAX_PARSE_BYTES": "1024",
            "REVSOLVE_TOOL_TIMEOUT_SECONDS": "1.5",
            "REVSOLVE_MAX_TOOL_OUTPUT_BYTES": "4096",
        }
    )
    assert config.max_parse_bytes == 1024
    assert config.tool_timeout_seconds == 1.5
    assert config.max_tool_output_bytes == 4096


@pytest.mark.parametrize("value", ["abc", "0", "-5", "1.5"])
def test_invalid_int_env_raises_config_error(value: str) -> None:
    with pytest.raises(ConfigError):
        AppConfig.from_env({"REVSOLVE_MAX_PARSE_BYTES": value})


@pytest.mark.parametrize("value", ["abc", "0", "-0.1", "nan", "inf"])
def test_invalid_float_env_raises_config_error(value: str) -> None:
    with pytest.raises(ConfigError):
        AppConfig.from_env({"REVSOLVE_TOOL_TIMEOUT_SECONDS": value})


def test_config_error_exit_code() -> None:
    assert ConfigError("bad").exit_code == 2


def test_configure_logging_returns_effective_level(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("REVSOLVE_LOG_LEVEL", raising=False)
    assert configure_logging() == "WARNING"
    assert logging.getLogger().level == logging.WARNING

    assert configure_logging("debug") == "DEBUG"
    assert logging.getLogger().level == logging.DEBUG

    monkeypatch.setenv("REVSOLVE_LOG_LEVEL", "error")
    assert configure_logging() == "ERROR"


def test_configure_logging_invalid_level_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REVSOLVE_LOG_LEVEL", "LOUD")
    assert configure_logging() == "WARNING"

    monkeypatch.setenv("REVSOLVE_LOG_LEVEL", "LOUD")
    assert configure_logging("INFO") == "INFO"

"""Tests for guarded external tool execution."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path

import pytest

from revsolve.utils.subprocess import ToolRun, run_tool

PYTHON = sys.executable


def test_run_tool_captures_stdout_and_exit_code() -> None:
    result = run_tool(
        [PYTHON, "-c", "print('hello')"],
        timeout=10.0,
        max_output_bytes=1024,
    )
    assert result.ok is True
    assert result.returncode == 0
    assert result.stdout.strip() == "hello"
    assert result.truncated is False
    assert result.timed_out is False


def test_run_tool_captures_stderr_and_nonzero_exit() -> None:
    result = run_tool(
        [PYTHON, "-c", "import sys; sys.stderr.write('bad'); sys.exit(3)"],
        timeout=10.0,
        max_output_bytes=1024,
    )
    assert result.ok is False
    assert result.returncode == 3
    assert result.stderr.strip() == "bad"
    assert result.error is None


def test_run_tool_stops_noisy_output_at_limit() -> None:
    result = run_tool(
        [PYTHON, "-c", "print('A' * 5000)"],
        timeout=10.0,
        max_output_bytes=100,
    )
    assert result.returncode == 0
    assert result.truncated is True
    assert len(result.stdout) == 100


def test_run_tool_stderr_is_bounded_too() -> None:
    result = run_tool(
        [PYTHON, "-c", "import sys; sys.stderr.write('B' * 5000)"],
        timeout=10.0,
        max_output_bytes=50,
    )
    assert result.truncated is True
    assert len(result.stderr) == 50


def test_run_tool_times_out() -> None:
    result = run_tool(
        [PYTHON, "-c", "import time; time.sleep(5)"],
        timeout=0.3,
        max_output_bytes=1024,
    )
    assert result.ok is False
    assert result.timed_out is True
    assert result.returncode is None
    assert result.error is not None
    assert "timed out" in result.error


def test_run_tool_missing_executable_returns_error() -> None:
    result = run_tool(
        ["revsolve-definitely-missing-tool"],
        timeout=1.0,
        max_output_bytes=1024,
    )
    assert result.ok is False
    assert result.returncode is None
    assert result.error is not None


def test_run_tool_does_not_use_shell(tmp_path: Path) -> None:
    # Arguments containing shell metacharacters must be passed literally, not interpreted.
    payload = "hello & echo injected > injected.txt"
    result = run_tool(
        [PYTHON, "-c", "import sys; print(sys.argv[1])", payload],
        timeout=10.0,
        max_output_bytes=1024,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == payload
    assert not (Path.cwd() / "injected.txt").exists()
    assert not (tmp_path / "injected.txt").exists()


def test_run_tool_validates_arguments() -> None:
    with pytest.raises(ValueError):
        run_tool([], timeout=1.0, max_output_bytes=10)
    with pytest.raises(ValueError):
        run_tool(["tool"], timeout=0.0, max_output_bytes=10)
    with pytest.raises(ValueError):
        run_tool(["tool"], timeout=1.0, max_output_bytes=0)


def test_run_tool_accepts_non_string_sequence() -> None:
    args: Sequence[str] = (PYTHON, "-c", "print('ok')")
    result = run_tool(args, timeout=10.0, max_output_bytes=1024)
    assert result.stdout.strip() == "ok"


def test_tool_run_ok_requires_no_error_and_zero_exit() -> None:
    assert ToolRun(0, "", "").ok is True
    assert ToolRun(1, "", "").ok is False
    assert ToolRun(None, "", "", timed_out=True).ok is False
    assert ToolRun(0, "", "", error="boom").ok is False

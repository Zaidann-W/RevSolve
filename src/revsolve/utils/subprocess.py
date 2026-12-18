"""Safe external-tool invocation with timeout and bounded output capture."""

from __future__ import annotations

import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from typing import BinaryIO, cast


@dataclass(frozen=True, slots=True)
class ToolRun:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and self.error is None


def run_tool(
    args: Sequence[str],
    *,
    timeout: float,
    max_output_bytes: int,
) -> ToolRun:
    """Run a trusted diagnostic tool using an argument list (never a shell).

    Output is captured through temporary files and read back with a hard byte
    limit, so a noisy tool cannot grow RevSolve's memory without bound.
    """

    if not args:
        raise ValueError("args must not be empty")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    if max_output_bytes <= 0:
        raise ValueError("max_output_bytes must be positive")

    command = [str(part) for part in args]
    try:
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            try:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    shell=False,
                )
            except OSError as exc:
                return ToolRun(None, "", "", error=f"{type(exc).__name__}: {exc}")

            timed_out = False
            try:
                returncode: int | None = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                process.kill()
                process.wait()
                returncode = None

            stdout_raw, stdout_truncated = _read_limited(
                cast(BinaryIO, stdout_file), max_output_bytes
            )
            stderr_raw, stderr_truncated = _read_limited(
                cast(BinaryIO, stderr_file), max_output_bytes
            )
            return ToolRun(
                returncode=returncode,
                stdout=stdout_raw.decode("utf-8", errors="replace"),
                stderr=stderr_raw.decode("utf-8", errors="replace"),
                timed_out=timed_out,
                truncated=stdout_truncated or stderr_truncated,
                error=f"timed out after {timeout:g} seconds" if timed_out else None,
            )
    except OSError as exc:
        return ToolRun(None, "", "", error=f"{type(exc).__name__}: {exc}")


def _read_limited(handle: BinaryIO, limit: int) -> tuple[bytes, bool]:
    handle.seek(0)
    data = handle.read(limit + 1)
    return data[:limit], len(data) > limit

"""Shared exception hierarchy and exit codes for RevSolve."""

from __future__ import annotations


class RevSolveError(Exception):
    """Base class for expected, user-facing RevSolve errors."""

    exit_code: int = 1

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


class InputPathError(RevSolveError):
    """The supplied input path is missing, unreadable, or not a regular file."""

    exit_code = 2


class ConfigError(RevSolveError):
    """Configuration from the environment is invalid."""

    exit_code = 2


class OutputError(RevSolveError):
    """A report could not be written to the requested output path."""

    exit_code = 1

"""Path validation and bounded file I/O helpers."""

from __future__ import annotations

from pathlib import Path

from revsolve.core.errors import InputPathError, OutputError


def validate_input_file(path: Path) -> Path:
    """Resolve and validate a user-supplied input path without opening it for execution."""

    try:
        resolved = path.expanduser().resolve(strict=False)
    except (OSError, RuntimeError, ValueError) as exc:
        detail = getattr(exc, "strerror", None) or str(exc)
        raise InputPathError(f"Invalid file path: {path} ({detail})") from exc

    try:
        if not resolved.exists():
            raise InputPathError(
                f"File not found: {path}",
                hint="Check the path and pass an existing local file.",
            )
        if resolved.is_dir():
            raise InputPathError(
                f"Path is a directory, not a file: {path}",
                hint="Pass a file path instead of a directory.",
            )
        if not resolved.is_file():
            raise InputPathError(f"Path is not a regular file: {path}")
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise InputPathError(f"Could not inspect file path: {path} ({detail})") from exc

    try:
        with resolved.open("rb") as handle:
            handle.read(1)
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise InputPathError(f"File is not readable: {path} ({detail})") from exc
    return resolved


def file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise InputPathError(f"Could not read file metadata: {path} ({detail})") from exc


def read_header(path: Path, size: int) -> bytes:
    """Read at most ``size`` bytes from the start of a file."""

    if size <= 0:
        raise ValueError("size must be positive")
    try:
        with path.open("rb") as handle:
            return handle.read(size)
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise InputPathError(f"Could not read file: {path} ({detail})") from exc


def write_text_file(path: Path, text: str) -> Path:
    """Write UTF-8 text, creating parent directories when needed."""

    target = path.expanduser()
    try:
        if target.exists() and target.is_dir():
            raise OutputError(f"Output path is a directory: {path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    except OutputError:
        raise
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise OutputError(f"Could not write output file: {path} ({detail})") from exc
    return target

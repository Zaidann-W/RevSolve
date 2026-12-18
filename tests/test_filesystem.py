"""Tests for filesystem validation and output helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from revsolve.core.errors import InputPathError, OutputError
from revsolve.utils.filesystem import (
    file_size,
    read_header,
    validate_input_file,
    write_text_file,
)


def test_validate_input_file_returns_resolved_path(tmp_path: Path) -> None:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"abc")
    result = validate_input_file(path)
    assert result == path.resolve()
    assert result.is_absolute()


def test_validate_input_file_missing_raises_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputPathError) as exc_info:
        validate_input_file(tmp_path / "missing.bin")
    assert exc_info.value.exit_code == 2
    assert exc_info.value.hint


def test_validate_input_file_directory_raises_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputPathError) as exc_info:
        validate_input_file(tmp_path)
    assert "directory" in exc_info.value.message.lower()
    assert exc_info.value.exit_code == 2


def test_validate_input_file_empty_file_is_valid(tmp_path: Path) -> None:
    path = tmp_path / "empty.bin"
    path.write_bytes(b"")
    assert validate_input_file(path) == path.resolve()


def test_file_size_reports_bytes(tmp_path: Path) -> None:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"12345")
    assert file_size(path) == 5


def test_file_size_missing_raises_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputPathError):
        file_size(tmp_path / "missing.bin")


def test_read_header_is_bounded(tmp_path: Path) -> None:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"0123456789")
    assert read_header(path, 4) == b"0123"
    assert read_header(path, 50) == b"0123456789"


def test_read_header_rejects_nonpositive_size(tmp_path: Path) -> None:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"abc")
    with pytest.raises(ValueError):
        read_header(path, 0)


def test_read_header_missing_raises_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputPathError):
        read_header(tmp_path / "missing.bin", 4)


def test_write_text_file_creates_parents_and_uses_lf(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "dir" / "report.json"
    result = write_text_file(target, "line1\nline2\n")
    assert result == target
    assert target.read_bytes() == b"line1\nline2\n"


def test_write_text_file_overwrites_existing(tmp_path: Path) -> None:
    target = tmp_path / "report.txt"
    target.write_text("old", encoding="utf-8")
    write_text_file(target, "new")
    assert target.read_text(encoding="utf-8") == "new"


def test_write_text_file_directory_target_raises_output_error(tmp_path: Path) -> None:
    with pytest.raises(OutputError) as exc_info:
        write_text_file(tmp_path, "data")
    assert exc_info.value.exit_code == 1


def test_write_text_file_blocked_parent_raises_output_error(tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    with pytest.raises(OutputError):
        write_text_file(blocker / "report.json", "data")

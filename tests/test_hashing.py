"""Tests for streaming SHA-256 and entropy helpers."""

from __future__ import annotations

import hashlib
import math
from pathlib import Path

import pytest

from revsolve.core.errors import InputPathError
from revsolve.utils.hashing import file_entropy, sha256_file


def test_sha256_file_matches_hashlib(tmp_path: Path) -> None:
    data = b"RevSolve test payload" * 1000
    path = tmp_path / "payload.bin"
    path.write_bytes(data)
    expected = hashlib.sha256(data).hexdigest()
    assert sha256_file(path) == expected
    assert sha256_file(path, chunk_size=7) == expected


def test_sha256_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "empty.bin"
    path.write_bytes(b"")
    assert sha256_file(path) == hashlib.sha256(b"").hexdigest()


def test_sha256_rejects_nonpositive_chunk_size(tmp_path: Path) -> None:
    path = tmp_path / "payload.bin"
    path.write_bytes(b"data")
    with pytest.raises(ValueError):
        sha256_file(path, chunk_size=0)


def test_sha256_missing_file_raises_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputPathError):
        sha256_file(tmp_path / "missing.bin")


def test_entropy_empty_file_is_zero(tmp_path: Path) -> None:
    path = tmp_path / "empty.bin"
    path.write_bytes(b"")
    assert file_entropy(path) == 0.0


def test_entropy_uniform_bytes_is_zero(tmp_path: Path) -> None:
    path = tmp_path / "uniform.bin"
    path.write_bytes(b"\x00" * 1024)
    assert file_entropy(path) == 0.0


def test_entropy_two_equal_symbols_is_one_bit(tmp_path: Path) -> None:
    path = tmp_path / "two.bin"
    path.write_bytes(b"\x00\xff" * 512)
    assert file_entropy(path) == pytest.approx(1.0)


def test_entropy_all_byte_values_is_eight_bits(tmp_path: Path) -> None:
    path = tmp_path / "all.bin"
    path.write_bytes(bytes(range(256)) * 8)
    assert file_entropy(path) == pytest.approx(8.0)


def test_entropy_chunked_matches_expected(tmp_path: Path) -> None:
    data = bytes(range(256)) * 4 + b"\x00" * 512
    path = tmp_path / "mixed.bin"
    path.write_bytes(data)
    counts = [data.count(value) for value in range(256)]
    expected = -sum((count / len(data)) * math.log2(count / len(data)) for count in counts if count)
    assert file_entropy(path) == pytest.approx(expected)
    assert file_entropy(path, chunk_size=13) == pytest.approx(expected)


def test_entropy_rejects_nonpositive_chunk_size(tmp_path: Path) -> None:
    path = tmp_path / "payload.bin"
    path.write_bytes(b"data")
    with pytest.raises(ValueError):
        file_entropy(path, chunk_size=0)


def test_entropy_missing_file_raises_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputPathError):
        file_entropy(tmp_path / "missing.bin")

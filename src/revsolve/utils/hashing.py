"""Streaming file hashing and byte-entropy helpers."""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from pathlib import Path

from revsolve.core.errors import InputPathError

CHUNK_SIZE = 1024 * 1024


def sha256_file(path: Path, *, chunk_size: int = CHUNK_SIZE) -> str:
    """Return the lowercase SHA-256 digest of a file using bounded memory."""

    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(chunk_size):
                digest.update(chunk)
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise InputPathError(f"Could not read file for hashing: {path} ({detail})") from exc
    return digest.hexdigest()


def file_entropy(path: Path, *, chunk_size: int = CHUNK_SIZE) -> float:
    """Return Shannon entropy in bits per byte for the whole file (0.0 for empty files)."""

    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    counts = [0] * 256
    total = 0
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(chunk_size):
                total += len(chunk)
                for byte, count in Counter(chunk).items():
                    counts[byte] += count
    except OSError as exc:
        detail = exc.strerror or str(exc)
        raise InputPathError(f"Could not read file for entropy: {path} ({detail})") from exc
    if total == 0:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy

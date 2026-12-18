"""Shared pytest fixtures for RevSolve tests."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def sample_elf(fixtures_dir: Path) -> Path:
    return fixtures_dir / "elf" / "sample_elf64_x86_64"


@pytest.fixture
def sample_pe(fixtures_dir: Path) -> Path:
    return fixtures_dir / "pe" / "sample_pe32plus_x64.exe"

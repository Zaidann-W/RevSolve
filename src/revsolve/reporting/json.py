"""Structured JSON report serialization."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel

from revsolve.utils.filesystem import write_text_file


def to_json_text(report: BaseModel) -> str:
    """Serialize a Pydantic report model with stable indentation and enum values."""

    return report.model_dump_json(indent=2) + "\n"


def write_json_report(report: BaseModel, path: Path) -> Path:
    return write_text_file(path, to_json_text(report))

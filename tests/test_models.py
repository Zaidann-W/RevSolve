"""Tests for standardized RevSolve data models."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from revsolve.core.models import (
    AnalysisResult,
    AnalysisStatus,
    Architecture,
    BinaryArtifact,
    BinaryFormat,
    Endianness,
    EngineCapability,
    EngineOperation,
    Finding,
    FindingStatus,
    FormatDetection,
    ParsedMetadata,
    ParserStatus,
    ProtectionResult,
    ProtectionStatus,
)


def _artifact(**overrides: object) -> BinaryArtifact:
    data: dict[str, object] = {
        "file_path": "/tmp/sample",
        "file_name": "sample",
        "file_size": 64,
        "sha256": "a" * 64,
        "detected_format": BinaryFormat.ELF,
        "detection_confidence": 0.99,
    }
    data.update(overrides)
    return BinaryArtifact.model_validate(data)


def test_binary_artifact_defaults() -> None:
    artifact = _artifact()
    assert artifact.architecture is Architecture.UNKNOWN
    assert artifact.endianness is Endianness.UNKNOWN
    assert artifact.parser_status is ParserStatus.UNSUPPORTED
    assert artifact.metadata == {}
    assert artifact.warnings == []


@pytest.mark.parametrize("bad_sha", ["abc", "G" * 64, "A" * 64, ""])
def test_binary_artifact_rejects_bad_sha256(bad_sha: str) -> None:
    with pytest.raises(ValidationError):
        _artifact(sha256=bad_sha)


@pytest.mark.parametrize("bad_confidence", [-0.1, 1.1])
def test_binary_artifact_rejects_bad_confidence(bad_confidence: float) -> None:
    with pytest.raises(ValidationError):
        _artifact(detection_confidence=bad_confidence)

    with pytest.raises(ValidationError):
        FormatDetection(
            format=BinaryFormat.ELF,
            confidence=bad_confidence,
            evidence=["test"],
        )


def test_binary_artifact_forbids_extra_fields() -> None:
    with pytest.raises(ValidationError):
        _artifact(unexpected="value")


def test_detection_recognized_property() -> None:
    recognized = FormatDetection(format=BinaryFormat.PE, confidence=0.99, evidence=["MZ"])
    unknown = FormatDetection(format=BinaryFormat.UNKNOWN, confidence=0.0, evidence=["none"])
    assert recognized.recognized is True
    assert unknown.recognized is False
    assert "recognized" not in recognized.model_dump()


def test_finding_and_protection_statuses_cover_required_values() -> None:
    assert {status.value for status in FindingStatus} == {
        "Confirmed",
        "Possible",
        "Unverified",
        "Inconclusive",
    }
    assert {status.value for status in ProtectionStatus} == {
        "Enabled",
        "Disabled",
        "Unknown",
        "Unsupported",
        "Inconclusive",
    }

    finding = Finding(
        id="F-001",
        title="Example finding",
        category="test",
        status=FindingStatus.POSSIBLE,
        confidence=0.5,
        evidence=["some bytes"],
        source_engine="test-engine",
    )
    assert finding.address is None

    protection = ProtectionResult(
        protection_name="NX",
        status=ProtectionStatus.UNKNOWN,
        evidence=[],
        explanation="No reliable evidence.",
    )
    assert protection.status is ProtectionStatus.UNKNOWN


def test_finding_confidence_is_bounded() -> None:
    with pytest.raises(ValidationError):
        Finding(
            id="F-002",
            title="Bad confidence",
            category="test",
            status=FindingStatus.CONFIRMED,
            confidence=1.5,
            source_engine="test-engine",
        )


def test_analysis_result_defaults_and_timestamp() -> None:
    result = AnalysisResult(
        engine="test-engine",
        analysis_type="format_detection",
        status=AnalysisStatus.COMPLETED,
        duration=0.01,
    )
    assert result.analysis_id
    assert result.timestamp.tzinfo is not None
    assert result.findings == []
    assert result.warnings == []


def test_engine_capability_defaults() -> None:
    capability = EngineCapability(engine_name="test-engine", available=False)
    assert capability.capabilities == []
    assert capability.supported_formats == []
    assert capability.limitations == []
    assert EngineOperation.METADATA.value == "metadata_parsing"


def test_parsed_metadata_defaults_are_unknown_not_guessed() -> None:
    parsed = ParsedMetadata()
    assert parsed.architecture is Architecture.UNKNOWN
    assert parsed.bitness is None
    assert parsed.endianness is Endianness.UNKNOWN
    assert parsed.platform is None
    assert parsed.file_type is None
    assert parsed.parser_status is ParserStatus.FAILED


def test_utc_now_is_timezone_aware() -> None:
    from revsolve.core.models import utc_now

    value = utc_now()
    assert value.tzinfo is UTC
    assert isinstance(value, datetime)

"""Standardized data models shared across RevSolve."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from revsolve import __version__

SCHEMA_VERSION = "0.1"
Bitness = Literal[32, 64]


def utc_now() -> datetime:
    return datetime.now(UTC)


class BinaryFormat(StrEnum):
    ELF = "ELF"
    PE = "PE"
    MACHO = "Mach-O"
    MACHO_FAT = "Mach-O Universal"
    JAVA_CLASS = "Java Class"
    DEX = "DEX"
    OAT = "OAT"
    WASM = "WebAssembly"
    UNKNOWN = "Unknown"


class FormatCategory(StrEnum):
    NATIVE = "Native Executable"
    MANAGED = "Managed Runtime / Bytecode"
    VIRTUAL_MACHINE = "Virtual Machine Format"
    RAW = "Raw Binary / Firmware"
    UNKNOWN = "Unknown"


class SupportLevel(StrEnum):
    METADATA = "Metadata parsing"
    IDENTIFICATION = "Identification only"
    PLANNED = "Not supported in v0.1"


class Architecture(StrEnum):
    X86 = "x86"
    X86_64 = "x86_64"
    ARM = "arm"
    AARCH64 = "aarch64"
    MIPS = "mips"
    POWERPC = "powerpc"
    RISCV = "riscv"
    UNKNOWN = "unknown"


class Endianness(StrEnum):
    LITTLE = "Little Endian"
    BIG = "Big Endian"
    UNKNOWN = "Unknown"


class ParserStatus(StrEnum):
    PARSED = "Parsed"
    PARTIAL = "Partial"
    FAILED = "Failed"
    UNSUPPORTED = "Unsupported"
    UNAVAILABLE = "Unavailable"
    SKIPPED = "Skipped"


class EngineOperation(StrEnum):
    METADATA = "metadata_parsing"
    STATIC_ANALYSIS = "static_analysis"
    DISASSEMBLY = "disassembly"
    DECOMPILATION = "decompilation"
    SYMBOLIC_EXECUTION = "symbolic_execution"
    DYNAMIC_DEBUGGING = "dynamic_debugging"
    LOGIC_ANALYSIS = "logic_analysis"


class AnalysisStatus(StrEnum):
    COMPLETED = "Completed"
    PARTIAL = "Partial"
    FAILED = "Failed"
    SKIPPED = "Skipped"
    UNSUPPORTED = "Unsupported"


class FindingStatus(StrEnum):
    CONFIRMED = "Confirmed"
    POSSIBLE = "Possible"
    UNVERIFIED = "Unverified"
    INCONCLUSIVE = "Inconclusive"


class ProtectionStatus(StrEnum):
    ENABLED = "Enabled"
    DISABLED = "Disabled"
    UNKNOWN = "Unknown"
    UNSUPPORTED = "Unsupported"
    INCONCLUSIVE = "Inconclusive"


class Finding(BaseModel):
    """A single traceable observation or hypothesis produced by an analyzer."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    category: str = Field(min_length=1)
    status: FindingStatus
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)
    address: str | None = None
    explanation: str = ""
    source_engine: str = Field(min_length=1)


class ProtectionResult(BaseModel):
    """A binary protection/mitigation check result.

    Missing evidence must stay ``Unknown``, ``Unsupported`` or ``Inconclusive``.
    """

    model_config = ConfigDict(extra="forbid")

    protection_name: str = Field(min_length=1)
    status: ProtectionStatus
    evidence: list[str] = Field(default_factory=list)
    explanation: str = ""


class EngineCapability(BaseModel):
    """Runtime description of what an engine adapter can do right now."""

    model_config = ConfigDict(extra="forbid")

    engine_name: str = Field(min_length=1)
    supported_formats: list[BinaryFormat] = Field(default_factory=list)
    supported_architectures: list[Architecture] = Field(default_factory=list)
    available: bool
    version: str | None = None
    capabilities: list[EngineOperation] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    executable_path: str | None = None


class FormatDetection(BaseModel):
    """Result of signature-based format recognition (not parsing)."""

    model_config = ConfigDict(extra="forbid")

    format: BinaryFormat
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)

    @property
    def recognized(self) -> bool:
        return self.format is not BinaryFormat.UNKNOWN


class BinaryArtifact(BaseModel):
    """Standardized description of an analyzed file."""

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(min_length=1)
    file_name: str = Field(min_length=1)
    file_size: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    detected_format: BinaryFormat
    architecture: Architecture = Architecture.UNKNOWN
    architectures: list[Architecture] = Field(default_factory=list)
    bitness: Bitness | None = None
    endianness: Endianness = Endianness.UNKNOWN
    platform: str | None = None
    file_type: str | None = None
    detection_confidence: float = Field(ge=0.0, le=1.0)
    parser_status: ParserStatus = ParserStatus.UNSUPPORTED
    parser_engine: str | None = None
    parser_version: str | None = None
    metadata: dict[str, JsonValue] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


@dataclass(frozen=True, slots=True)
class ParsedMetadata:
    """Normalized output of a format metadata adapter.

    Unknown values stay ``None`` / ``UNKNOWN``; adapters never invent metadata.
    """

    architecture: Architecture = Architecture.UNKNOWN
    architectures: list[Architecture] = field(default_factory=list)
    bitness: Bitness | None = None
    endianness: Endianness = Endianness.UNKNOWN
    platform: str | None = None
    file_type: str | None = None
    metadata: dict[str, JsonValue] = field(default_factory=dict)
    parser_status: ParserStatus = ParserStatus.FAILED
    warnings: list[str] = field(default_factory=list)


class AnalysisResult(BaseModel):
    """Outcome of one analysis step performed by one engine."""

    model_config = ConfigDict(extra="forbid")

    analysis_id: str = Field(default_factory=lambda: str(uuid4()))
    engine: str = Field(min_length=1)
    analysis_type: str = Field(min_length=1)
    status: AnalysisStatus
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=utc_now)
    duration: float = Field(ge=0.0)


class FormatInfo(BaseModel):
    """Static format registry entry shown by ``revsolve list`` and docs."""

    model_config = ConfigDict(extra="forbid")

    format: BinaryFormat | None
    display_name: str = Field(min_length=1)
    category: FormatCategory
    signature: str = Field(min_length=1)
    support_level: SupportLevel
    parser_engine: str | None = None
    notes: str = ""


class FormatsListReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    command: str = "formats.list"
    generated_at: datetime = Field(default_factory=utc_now)
    lief_available: bool = False
    formats: list[FormatInfo] = Field(default_factory=list)


class DetectionReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    command: str = "formats.detect"
    generated_at: datetime = Field(default_factory=utc_now)
    file_path: str = Field(min_length=1)
    file_size: int = Field(ge=0)
    detection: FormatDetection
    category: FormatCategory
    support_level: SupportLevel
    parser_support: str


class TriageReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    generated_at: datetime = Field(default_factory=utc_now)
    artifact: BinaryArtifact
    detection: FormatDetection
    analysis_results: list[AnalysisResult] = Field(default_factory=list)
    capabilities: list[EngineCapability] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    next_steps: list[str] = Field(default_factory=list)
    execution_performed: bool = False
    network_access_performed: bool = False


class PackageStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    installed: bool
    version: str | None = None
    required: bool


class DoctorReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    command: str = "doctor"
    generated_at: datetime = Field(default_factory=utc_now)
    revsolve_version: str = __version__
    environment: dict[str, str] = Field(default_factory=dict)
    packages: list[PackageStatus] = Field(default_factory=list)
    engines: list[EngineCapability] = Field(default_factory=list)
    formats: list[FormatInfo] = Field(default_factory=list)
    execution_policy: str = (
        "Static triage only. Analyzed binaries are never executed and network access is not used."
    )

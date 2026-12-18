"""Application orchestration for format detection, triage, formats, and doctor."""

from __future__ import annotations

import importlib.metadata
import logging
import platform
import time
from pathlib import Path

from revsolve.core.capabilities import engine_display_name
from revsolve.core.config import AppConfig
from revsolve.core.models import (
    AnalysisResult,
    AnalysisStatus,
    BinaryArtifact,
    BinaryFormat,
    DetectionReport,
    DoctorReport,
    FormatDetection,
    FormatInfo,
    FormatsListReport,
    PackageStatus,
    ParsedMetadata,
    ParserStatus,
    SupportLevel,
    TriageReport,
)
from revsolve.core.registry import EngineRegistry
from revsolve.formats.detector import detect_file
from revsolve.formats.registry import get_format_info, list_format_infos
from revsolve.utils.filesystem import file_size, validate_input_file
from revsolve.utils.hashing import file_entropy, sha256_file

logger = logging.getLogger(__name__)

_PARSER_STATUS_TO_ANALYSIS: dict[ParserStatus, AnalysisStatus] = {
    ParserStatus.PARSED: AnalysisStatus.COMPLETED,
    ParserStatus.PARTIAL: AnalysisStatus.PARTIAL,
    ParserStatus.FAILED: AnalysisStatus.FAILED,
    ParserStatus.UNSUPPORTED: AnalysisStatus.UNSUPPORTED,
    ParserStatus.UNAVAILABLE: AnalysisStatus.SKIPPED,
    ParserStatus.SKIPPED: AnalysisStatus.SKIPPED,
}


class Orchestrator:
    """Coordinates detection, capability selection, metadata parsing, and reports."""

    def __init__(self, config: AppConfig, registry: EngineRegistry) -> None:
        self._config = config
        self._registry = registry

    @property
    def registry(self) -> EngineRegistry:
        return self._registry

    def detect(self, path: Path) -> FormatDetection:
        resolved = validate_input_file(path)
        return detect_file(resolved)

    def detection_report(self, path: Path) -> DetectionReport:
        resolved = validate_input_file(path)
        size = file_size(resolved)
        detection = detect_file(resolved)
        info = get_format_info(detection.format)
        return DetectionReport(
            file_path=str(resolved),
            file_size=size,
            detection=detection,
            category=info.category,
            support_level=info.support_level,
            parser_support=self._describe_parser_support(info),
        )

    def formats_list(self) -> FormatsListReport:
        lief_capability = self._registry.get_capability("lief")
        return FormatsListReport(
            lief_available=bool(lief_capability and lief_capability.available),
            formats=list_format_infos(),
        )

    def triage(self, path: Path) -> TriageReport:
        resolved = validate_input_file(path)
        size = file_size(resolved)
        detect_started = time.perf_counter()
        detection = detect_file(resolved)
        detect_duration = max(0.0, time.perf_counter() - detect_started)
        digest = sha256_file(resolved)
        entropy = file_entropy(resolved)
        info = get_format_info(detection.format)

        analysis_results: list[AnalysisResult] = [
            AnalysisResult(
                engine="revsolve.detector",
                analysis_type="format_detection",
                status=AnalysisStatus.COMPLETED,
                duration=detect_duration,
            )
        ]

        parse_started = time.perf_counter()
        parser_status, parsed, parser_engine, parser_version, parser_warnings = (
            self._extract_metadata(resolved, detection, info)
        )
        parse_duration = max(0.0, time.perf_counter() - parse_started)
        warnings = list(parser_warnings)

        analysis_results.append(
            AnalysisResult(
                engine=parser_engine or "revsolve.triage",
                analysis_type="metadata_parsing",
                status=_PARSER_STATUS_TO_ANALYSIS[parser_status],
                warnings=list(warnings),
                duration=parse_duration,
            )
        )

        metadata = dict(parsed.metadata)
        metadata["byte_entropy"] = round(entropy, 4)

        artifact = BinaryArtifact(
            file_path=str(resolved),
            file_name=resolved.name,
            file_size=size,
            sha256=digest,
            detected_format=detection.format,
            architecture=parsed.architecture,
            architectures=parsed.architectures,
            bitness=parsed.bitness,
            endianness=parsed.endianness,
            platform=parsed.platform,
            file_type=parsed.file_type,
            detection_confidence=detection.confidence,
            parser_status=parser_status,
            parser_engine=parser_engine,
            parser_version=parser_version,
            metadata=metadata,
            warnings=warnings,
        )

        limitations = self._limitations(detection.format, info, parser_status)
        next_steps = self._next_steps(detection.format, info, parser_status)

        return TriageReport(
            artifact=artifact,
            detection=detection,
            analysis_results=analysis_results,
            capabilities=self._registry.capabilities(),
            limitations=limitations,
            next_steps=next_steps,
            execution_performed=False,
            network_access_performed=False,
        )

    def doctor(self) -> DoctorReport:
        return DoctorReport(
            environment={
                "python_version": platform.python_version(),
                "os": platform.platform(),
                "machine": platform.machine(),
            },
            packages=[
                _package_status("typer", required=True),
                _package_status("rich", required=True),
                _package_status("pydantic", required=True),
                _package_status("lief", required=False),
            ],
            engines=self._registry.capabilities(),
            formats=list_format_infos(),
        )

    def _extract_metadata(
        self,
        resolved: Path,
        detection: FormatDetection,
        info: FormatInfo,
    ) -> tuple[ParserStatus, ParsedMetadata, str | None, str | None, list[str]]:
        if info.support_level is not SupportLevel.METADATA:
            if detection.format is BinaryFormat.UNKNOWN:
                warning = "No known binary format signature matched."
            else:
                warning = (
                    f"{info.display_name} is recognized by signature only; "
                    "metadata parsing is not implemented in v0.1."
                )
            return ParserStatus.UNSUPPORTED, ParsedMetadata(), None, None, [warning]

        parser_engine = info.parser_engine
        capability = self._registry.get_capability(parser_engine) if parser_engine else None
        adapter = self._registry.select_metadata_adapter(detection.format)
        display_name = engine_display_name(parser_engine or "parser")

        if capability is None or adapter is None:
            if capability is not None and not capability.available:
                warning = _unavailable_warning(parser_engine)
                return ParserStatus.UNAVAILABLE, ParsedMetadata(), parser_engine, None, [warning]
            warning = (
                f"{info.display_name} was detected, but no compatible metadata parser "
                f"is available for it (required engine: {display_name})."
            )
            return ParserStatus.UNSUPPORTED, ParsedMetadata(), parser_engine, None, [warning]

        parser_version = capability.version
        parsed = adapter.parse(
            resolved,
            detection,
            max_parse_bytes=self._config.max_parse_bytes,
        )
        return parsed.parser_status, parsed, parser_engine, parser_version, list(parsed.warnings)

    def _describe_parser_support(self, info: FormatInfo) -> str:
        if info.support_level is SupportLevel.METADATA:
            engine_name = info.parser_engine or "parser"
            display_name = engine_display_name(engine_name)
            capability = self._registry.get_capability(engine_name)
            if capability is not None and capability.available:
                return f"Available ({display_name} metadata parsing)"
            return f"Unavailable ({display_name} is not installed)"
        if info.support_level is SupportLevel.IDENTIFICATION:
            return "Identification only (no metadata parser in v0.1)"
        return "Not supported in v0.1"

    def _limitations(
        self,
        binary_format: BinaryFormat,
        info: FormatInfo,
        parser_status: ParserStatus,
    ) -> list[str]:
        limitations = [
            "Static triage only; the analyzed binary was not executed.",
            "Network access is not used during triage.",
            "v0.1 covers identification and metadata parsing only; strings, symbols, "
            "disassembly, decompilation, dynamic, and symbolic analysis are not implemented.",
            "Whole-file byte entropy is informational and does not prove packing or encryption.",
        ]
        if binary_format is BinaryFormat.UNKNOWN:
            limitations.append(
                "Format was not recognized; raw/firmware format and architecture "
                "configuration is planned for a later milestone."
            )
        elif info.support_level is SupportLevel.IDENTIFICATION:
            limitations.append(
                f"{info.display_name} support is limited to signature identification in v0.1; "
                "metadata is not parsed."
            )
        if parser_status is ParserStatus.UNAVAILABLE:
            limitations.append(
                "LIEF is not installed; ELF, PE, and Mach-O metadata parsing is unavailable."
            )
        elif parser_status is ParserStatus.FAILED:
            limitations.append(
                "LIEF could not parse the file; architecture, platform, and file type "
                "remain unknown."
            )
        elif parser_status is ParserStatus.PARTIAL:
            limitations.append(
                "LIEF metadata is incomplete; unknown fields are reported as unknown "
                "rather than guessed."
            )
        elif parser_status is ParserStatus.SKIPPED:
            limitations.append(
                "LIEF metadata parsing was skipped because the file exceeds "
                "REVSOLVE_MAX_PARSE_BYTES."
            )
        return limitations

    def _next_steps(
        self,
        binary_format: BinaryFormat,
        info: FormatInfo,
        parser_status: ParserStatus,
    ) -> list[str]:
        if binary_format is BinaryFormat.UNKNOWN:
            return [
                "Verify the file is complete and not wrapped in a custom container.",
                "Inspect the first bytes in a hex viewer; raw/firmware format configuration "
                "is planned for a later milestone.",
                "Run `revsolve doctor` to review available analysis engines.",
            ]
        if parser_status is ParserStatus.UNAVAILABLE:
            return [
                'Install optional LIEF support with: pip install "revsolve[analysis]"',
                "Re-run `revsolve triage <file>` after installing LIEF to extract format metadata.",
                "Run `revsolve doctor` to confirm engine availability.",
            ]
        if parser_status is ParserStatus.SKIPPED:
            return [
                "Metadata parsing was skipped because the file exceeds the configured size "
                "limit (REVSOLVE_MAX_PARSE_BYTES).",
                "Raise REVSOLVE_MAX_PARSE_BYTES only if you trust the file and have enough memory.",
                "Run `revsolve detect <file>` to inspect signature evidence separately.",
            ]
        if parser_status in {ParserStatus.FAILED, ParserStatus.PARTIAL}:
            return [
                "Treat metadata as incomplete; check the file for truncation, malformed "
                "headers, or missing sections.",
                "Run `revsolve triage <file> --json` to archive warnings with the report.",
                "Run `revsolve detect <file>` to inspect signature evidence separately.",
            ]
        if info.support_level is SupportLevel.IDENTIFICATION:
            return [
                f"Record {info.display_name} as a confirmed signature-level format fact.",
                "Format-specific metadata parsing is planned for a later milestone "
                "(not available in v0.1).",
                "Run `revsolve doctor` to review available analysis engines.",
            ]
        return [
            "Review parser metadata and warnings in this report.",
            "Archive this result with `revsolve triage <file> --output triage.json` or "
            "use `--json` in automation.",
            "Static strings and function-level analysis are planned for v0.2 and are not "
            "implemented in this build.",
        ]


def _unavailable_warning(parser_engine: str | None) -> str:
    if parser_engine == "lief":
        return (
            "LIEF is not installed; metadata extraction was skipped. "
            'Install optional analysis support with: pip install "revsolve[analysis]"'
        )
    return (
        f"{engine_display_name(parser_engine or 'parser')} is not available; "
        "metadata extraction was skipped."
    )


def _package_status(name: str, *, required: bool) -> PackageStatus:
    try:
        version = importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return PackageStatus(name=name, installed=False, version=None, required=required)
    return PackageStatus(name=name, installed=True, version=version, required=required)

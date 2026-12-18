"""End-to-end CLI tests through Typer's CliRunner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from revsolve import __version__
from revsolve.cli.app import app

runner = CliRunner()


def _invoke(args: list[str], **kwargs: object):
    return runner.invoke(app, args, **kwargs)


def test_top_level_help() -> None:
    result = _invoke(["--help"])
    assert result.exit_code == 0
    for expected in ("list", "detect", "triage", "doctor"):
        assert expected in result.stdout
    assert "formats  " not in result.stdout
    assert "never" in result.stdout.lower()


def test_version_flag() -> None:
    result = _invoke(["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"RevSolve {__version__}"


def test_only_v01_commands_are_registered() -> None:
    assert {command.name for command in app.registered_commands} == {
        "list",
        "detect",
        "triage",
        "doctor",
    }
    assert {group.name for group in app.registered_groups} == {"formats"}
    formats_group = next(group for group in app.registered_groups if group.name == "formats")
    assert {command.name for command in formats_group.typer_instance.registered_commands} == {
        "list",
        "detect",
    }


def test_legacy_formats_group_still_works() -> None:
    result = _invoke(["list", "--json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["command"] == "formats.list"


def test_formats_help_lists_subcommands() -> None:
    result = _invoke(["formats", "--help"])
    assert result.exit_code == 0
    assert "list" in result.stdout
    assert "detect" in result.stdout


def test_formats_list_text() -> None:
    result = _invoke(["list"])
    assert result.exit_code == 0
    assert "SUPPORTED FORMATS" in result.stdout
    assert "ELF" in result.stdout
    assert "WebAssembly" in result.stdout
    assert "LIEF metadata parser: available" in result.stdout


def test_formats_list_json() -> None:
    result = _invoke(["list", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["command"] == "formats.list"
    assert payload["schema_version"] == "0.1"
    assert payload["lief_available"] is True
    names = [item["display_name"] for item in payload["formats"]]
    assert any("ELF" in name for name in names)
    assert any("Raw binary" in name for name in names)
    assert result.stderr == ""


def test_formats_list_json_with_output(tmp_path: Path) -> None:
    target = tmp_path / "out" / "formats.json"
    result = _invoke(["list", "--json", "--output", str(target)])
    assert result.exit_code == 0
    assert json.loads(result.stdout) == json.loads(target.read_text(encoding="utf-8"))
    assert "JSON report written" not in result.stdout


def test_formats_detect_elf_text(sample_elf: Path) -> None:
    result = _invoke(["detect", str(sample_elf)])
    assert result.exit_code == 0
    assert "FORMAT DETECTION" in result.stdout
    assert "SIGNATURE EVIDENCE" in result.stdout
    assert "ELF" in result.stdout
    assert "No binary execution performed." in result.stdout
    assert "No network access performed." in result.stdout


def test_formats_detect_json(sample_pe: Path, tmp_path: Path) -> None:
    target = tmp_path / "detect.json"
    result = _invoke(["detect", str(sample_pe), "--json", "--output", str(target)])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["command"] == "formats.detect"
    assert payload["detection"]["format"] == "PE"
    assert payload["detection"]["confidence"] == 0.99
    assert payload["support_level"] == "Metadata parsing"
    assert "Available" in payload["parser_support"]
    assert json.loads(target.read_text(encoding="utf-8")) == payload


def test_formats_detect_unknown_and_unsupported(fixtures_dir: Path) -> None:
    unknown = fixtures_dir / "unknown" / "random.bin"
    result = _invoke(["detect", str(unknown), "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["detection"]["format"] == "Unknown"
    assert payload["detection"]["confidence"] == 0.0

    wasm = fixtures_dir / "wasm" / "sample.wasm"
    result = _invoke(["detect", str(wasm)])
    assert result.exit_code == 0
    assert "Identification only" in result.stdout


def test_triage_elf_text(sample_elf: Path, tmp_path: Path) -> None:
    target = tmp_path / "triage.json"
    result = _invoke(["triage", str(sample_elf), "--output", str(target)])
    assert result.exit_code == 0
    for heading in (
        "BINARY INFORMATION",
        "PARSER STATUS",
        "FORMAT METADATA",
        "SIGNATURE EVIDENCE",
        "ENGINE CAPABILITIES",
        "ANALYSIS STATUS",
        "KNOWN LIMITATIONS",
        "SUGGESTED NEXT STEPS",
    ):
        assert heading in result.stdout
    assert "x86_64" in result.stdout
    assert "Binary execution performed: No." in result.stdout
    assert "Network access performed: No." in result.stdout
    assert "JSON report written to:" in result.stdout
    written = json.loads(target.read_text(encoding="utf-8"))
    assert written["artifact"]["detected_format"] == "ELF"
    assert written["execution_performed"] is False


def test_triage_pe_json(sample_pe: Path) -> None:
    result = _invoke(["triage", str(sample_pe), "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "0.1"
    artifact = payload["artifact"]
    assert artifact["detected_format"] == "PE"
    assert artifact["architecture"] == "x86_64"
    assert artifact["bitness"] == 64
    assert artifact["platform"] == "Windows"
    assert artifact["parser_status"] == "Parsed"
    assert artifact["parser_engine"] == "lief"
    assert len(artifact["sha256"]) == 64
    assert payload["execution_performed"] is False
    assert payload["network_access_performed"] is False
    assert [item["analysis_type"] for item in payload["analysis_results"]] == [
        "format_detection",
        "metadata_parsing",
    ]
    assert result.stderr == ""


def test_triage_unsupported_format_text_and_json(fixtures_dir: Path) -> None:
    wasm = fixtures_dir / "wasm" / "sample.wasm"
    text_result = _invoke(["triage", str(wasm)])
    assert text_result.exit_code == 0
    assert "WebAssembly" in text_result.stdout
    assert "Unsupported" in text_result.stdout
    assert "SIGNATURE EVIDENCE" in text_result.stdout

    json_result = _invoke(["triage", str(wasm), "--json"])
    payload = json.loads(json_result.stdout)
    assert payload["artifact"]["detected_format"] == "WebAssembly"
    assert payload["artifact"]["parser_status"] == "Unsupported"
    assert payload["analysis_results"][1]["status"] == "Unsupported"


def test_triage_malformed_warning_text(fixtures_dir: Path) -> None:
    bad = fixtures_dir / "pe" / "malformed_pe"
    result = _invoke(["triage", str(bad)])
    assert result.exit_code == 0
    assert "Failed" in result.stdout
    assert "WARNINGS" in result.stdout
    assert "LIEF returned no binary object" in result.stdout


def test_triage_unknown_and_empty_files(fixtures_dir: Path) -> None:
    empty = fixtures_dir / "unknown" / "empty.bin"
    result = _invoke(["triage", str(empty), "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["artifact"]["file_size"] == 0
    assert payload["artifact"]["detected_format"] == "Unknown"
    assert payload["artifact"]["metadata"]["byte_entropy"] == 0.0


def test_doctor_text() -> None:
    result = _invoke(["doctor"])
    assert result.exit_code == 0
    for heading in (
        "ENVIRONMENT",
        "PYTHON PACKAGES",
        "ENGINE CAPABILITIES",
        "FORMAT SUPPORT",
        "DIAGNOSTIC NOTES",
        "SAFETY STATUS",
    ):
        assert heading in result.stdout
    assert "LIEF" in result.stdout
    assert "Ghidra" in result.stdout


def test_doctor_json() -> None:
    result = _invoke(["doctor", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["command"] == "doctor"
    assert payload["revsolve_version"] == __version__
    assert payload["environment"]["python_version"]
    packages = {item["name"]: item for item in payload["packages"]}
    assert packages["lief"]["installed"] is True
    assert packages["lief"]["required"] is False
    engine_names = [item["engine_name"] for item in payload["engines"]]
    assert engine_names == ["lief", "ghidra", "rizin", "capstone", "angr", "gdb"]
    assert result.stderr == ""


def test_missing_file_errors_text_and_json(tmp_path: Path) -> None:
    missing = tmp_path / "missing.bin"
    text_result = _invoke(["triage", str(missing)])
    assert text_result.exit_code == 2
    assert "File not found" in text_result.stderr

    json_result = _invoke(["detect", str(missing), "--json"])
    assert json_result.exit_code == 2
    assert json_result.stdout == ""
    payload = json.loads(json_result.stderr)
    assert payload["error"]["type"] == "InputPathError"
    assert "File not found" in payload["error"]["message"]
    assert payload["error"]["hint"]


def test_directory_input_is_rejected(tmp_path: Path) -> None:
    result = _invoke(["triage", str(tmp_path), "--json"])
    assert result.exit_code == 2
    payload = json.loads(result.stderr)
    assert payload["error"]["type"] == "InputPathError"


def test_invalid_config_env_reports_error(
    sample_elf: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("REVSOLVE_MAX_PARSE_BYTES", "not-a-number")
    result = _invoke(["triage", str(sample_elf), "--json"])
    assert result.exit_code == 2
    payload = json.loads(result.stderr)
    assert payload["error"]["type"] == "ConfigError"
    assert "REVSOLVE_MAX_PARSE_BYTES" in payload["error"]["message"]


def test_size_limit_env_skips_parsing(sample_elf: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REVSOLVE_MAX_PARSE_BYTES", "8")
    result = _invoke(["triage", str(sample_elf), "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["artifact"]["parser_status"] == "Skipped"
    assert payload["artifact"]["architecture"] == "unknown"
    assert payload["analysis_results"][1]["status"] == "Skipped"


def test_output_path_directory_fails(sample_elf: Path, tmp_path: Path) -> None:
    result = _invoke(["triage", str(sample_elf), "--json", "--output", str(tmp_path)])
    assert result.exit_code == 1
    assert result.stdout == ""
    payload = json.loads(result.stderr)
    assert payload["error"]["type"] == "OutputError"


def test_verbose_flag_keeps_json_stdout_clean(sample_elf: Path) -> None:
    result = _invoke(["--verbose", "triage", str(sample_elf), "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["artifact"]["detected_format"] == "ELF"


def test_doctor_output_file(sample_elf: Path, tmp_path: Path) -> None:
    del sample_elf
    target = tmp_path / "doctor.json"
    result = _invoke(["doctor", "--output", str(target)])
    assert result.exit_code == 0
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["command"] == "doctor"
    assert "JSON report written to:" in result.stdout

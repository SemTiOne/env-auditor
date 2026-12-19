from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from env_auditor.audit import AuditResult, AuditStatus, evaluate_audit
from env_auditor.config import EnvAuditorConfig
from env_auditor.differ import diff_keys
from env_auditor.models import DiagnosticCode, ScanDiagnostic, Severity
from env_auditor.parser import ParsedEnvFile
from env_auditor.reporter import render_json, render_text
from env_auditor.scanner import (
    DynamicRef,
    Occurrence,
    ScanResult,
    ScanSnapshot,
)


def scan_with(*keys: str, diagnostics: tuple[ScanDiagnostic, ...] = ()) -> ScanResult:
    scan = ScanResult()
    for key in keys:
        scan.references[key] = [Occurrence(file="app.py", line=1)]
    scan.diagnostics.extend(diagnostics)
    return scan


def env_with(**values: str) -> ParsedEnvFile:
    return ParsedEnvFile(path=Path(".env.example"), keys_with_values=values)


def result_with(status: AuditStatus) -> AuditResult:
    return AuditResult(
        diff=diff_keys(frozenset(), frozenset(), frozenset()),
        scan=ScanSnapshot.from_scan_result(ScanResult()),
        status=status,
    )


def diagnostic_with(
    code: DiagnosticCode = DiagnosticCode.FILE_TOO_LARGE,
    *,
    severity: Severity = "error",
    path: str = "big.py",
    line: int | None = None,
    message: str = "file exceeds the 1 MB scan limit",
) -> ScanDiagnostic:
    return ScanDiagnostic(
        code=code,
        severity=severity,
        path=path,
        line=line,
        message=message,
    )


def test_documented_keys_pass():
    result = evaluate_audit(EnvAuditorConfig(), scan_with("KEY"), env_with(KEY="value"))

    assert result.status is AuditStatus.PASS
    assert result.exit_code == 0
    assert result.passed is True
    assert result.diff.undocumented == frozenset()


def test_undocumented_key_fails():
    result = evaluate_audit(EnvAuditorConfig(), scan_with("MISSING"), env_with())

    assert result.status is AuditStatus.FAIL
    assert result.exit_code == 1
    assert result.passed is False
    assert result.diff.undocumented == frozenset({"MISSING"})


def test_strict_turns_stale_into_failure():
    strict = evaluate_audit(
        EnvAuditorConfig(strict=True), scan_with(), env_with(STALE="1")
    )
    lenient = evaluate_audit(
        EnvAuditorConfig(strict=False), scan_with(), env_with(STALE="1")
    )

    assert strict.status is AuditStatus.FAIL
    assert strict.exit_code == 1
    assert lenient.status is AuditStatus.PASS
    assert lenient.exit_code == 0


def test_required_missing_fails():
    cfg = EnvAuditorConfig(required_keys=["REQUIRED"])
    result = evaluate_audit(cfg, scan_with(), env_with())

    assert result.status is AuditStatus.FAIL
    assert result.exit_code == 1
    assert result.diff.required_missing == frozenset({"REQUIRED"})


def test_ignore_keys_suppresses_verdict_but_not_diff():
    cfg = EnvAuditorConfig(ignore_keys=["IGNORED"])
    result = evaluate_audit(cfg, scan_with("IGNORED"), env_with())

    assert result.exit_code == 0
    assert result.status is AuditStatus.PASS
    assert result.ignore_keys == frozenset({"IGNORED"})
    assert result.diff.undocumented == frozenset({"IGNORED"})


def test_missing_values_do_not_fail_by_default():
    result = evaluate_audit(EnvAuditorConfig(), scan_with("EMPTY"), env_with(EMPTY=""))

    assert result.status is AuditStatus.PASS
    assert result.diff.missing_values == frozenset({"EMPTY"})


def test_ignore_flags_are_carried_on_the_result():
    cfg = EnvAuditorConfig(ignore_stale=True, ignore_missing=True)
    result = evaluate_audit(cfg, scan_with(), env_with())

    assert result.ignore_stale is True
    assert result.ignore_missing is True


def test_exit_code_is_derived_from_status():
    assert result_with(AuditStatus.PASS).exit_code == 0
    assert result_with(AuditStatus.FAIL).exit_code == 1
    assert result_with(AuditStatus.INCOMPLETE).exit_code == 2


def test_exit_code_cannot_be_set_independently():
    with pytest.raises(TypeError):
        AuditResult(
            diff=diff_keys(frozenset(), frozenset(), frozenset()),
            scan=ScanSnapshot.from_scan_result(ScanResult()),
            status=AuditStatus.PASS,
            exit_code=1,  # type: ignore[call-arg]
        )


@pytest.mark.parametrize(
    ("status_name", "exit_code", "legacy_result"),
    [
        ("PASS", 0, "pass"),
        ("FAIL", 1, "fail"),
        ("INCOMPLETE", 2, "fail"),
    ],
)
def test_text_json_and_exit_code_share_one_verdict(
    status_name: str, exit_code: int, legacy_result: str
):
    status = AuditStatus[status_name]
    result = result_with(status)

    text = render_text(result, use_color=False)
    data = json.loads(render_json(result))

    assert f"Result: {status.value.upper()}" in text
    assert data["result"] == legacy_result
    assert data["status"] == status.value
    assert data["exit_code"] == exit_code
    assert result.exit_code == exit_code


def test_scan_completeness_is_derived_from_diagnostic_severity():
    warning = diagnostic_with(
        DiagnosticCode.GITIGNORE_TOO_LARGE,
        severity="warning",
        path=".gitignore",
    )

    assert ScanSnapshot.from_scan_result(scan_with()).incomplete is False
    assert (
        ScanSnapshot.from_scan_result(
            scan_with(diagnostics=(diagnostic_with(),))
        ).incomplete
        is True
    )
    assert (
        ScanSnapshot.from_scan_result(scan_with(diagnostics=(warning,))).incomplete
        is False
    )


def test_error_diagnostic_makes_scan_incomplete():
    result = evaluate_audit(
        EnvAuditorConfig(),
        scan_with("KEY", diagnostics=(diagnostic_with(),)),
        env_with(KEY="value"),
    )

    assert result.status is AuditStatus.INCOMPLETE
    assert result.exit_code == 2
    assert result.passed is False
    assert result.diff.undocumented == frozenset()


def test_incomplete_wins_over_policy_findings_and_reports_both():
    diagnostic = diagnostic_with()
    result = evaluate_audit(
        EnvAuditorConfig(),
        scan_with("MISSING", diagnostics=(diagnostic,)),
        env_with(),
    )

    assert result.status is AuditStatus.INCOMPLETE
    assert result.exit_code == 2
    assert result.diff.undocumented == frozenset({"MISSING"})

    text = render_text(result, use_color=False)
    assert "Result: INCOMPLETE" in text
    assert "exit code 2" in text
    assert "MISSING" in text
    assert "big.py" in text
    assert "FILE_TOO_LARGE" in text

    data = json.loads(render_json(result))
    assert data["status"] == "incomplete"
    assert data["result"] == "fail"
    assert data["exit_code"] == 2
    assert data["undocumented"][0]["key"] == "MISSING"
    assert data["diagnostics"] == [
        {
            "code": "FILE_TOO_LARGE",
            "severity": "error",
            "path": "big.py",
            "line": None,
            "message": "file exceeds the 1 MB scan limit",
        }
    ]


def test_warning_diagnostic_does_not_make_scan_incomplete():
    diagnostic = diagnostic_with(
        DiagnosticCode.GITIGNORE_TOO_LARGE,
        severity="warning",
        path=".gitignore",
        message=".gitignore exceeds 512 KB, skipping gitignore parsing",
    )
    result = evaluate_audit(
        EnvAuditorConfig(),
        scan_with("KEY", diagnostics=(diagnostic,)),
        env_with(KEY="value"),
    )

    assert result.status is AuditStatus.PASS
    assert result.exit_code == 0
    assert result.passed is True

    text = render_text(result, use_color=False)
    assert "Result: PASS" in text
    assert "INCOMPLETE" not in text

    data = json.loads(render_json(result))
    assert data["status"] == "pass"
    assert data["exit_code"] == 0
    assert data["diagnostics"][0]["severity"] == "warning"


def test_incomplete_with_ignore_stale_does_not_emit_stale_note():
    cfg = EnvAuditorConfig(strict=True, ignore_stale=True)
    result = evaluate_audit(
        cfg,
        scan_with(diagnostics=(diagnostic_with(),)),
        env_with(STALE="1"),
    )

    assert result.status is AuditStatus.INCOMPLETE
    text = render_text(result, use_color=False)
    assert "Result: INCOMPLETE" in text
    assert "stale variables under --strict" not in text

    data = json.loads(render_json(result))
    assert data["status"] == "incomplete"
    assert "note" not in data


def test_text_output_notes_additional_occurrences():
    scan = ScanResult()
    scan.references["MANY"] = [
        Occurrence(file="app.py", line=line) for line in range(1, 7)
    ]
    result = evaluate_audit(EnvAuditorConfig(), scan, env_with())

    text = render_text(result, use_color=False)
    assert "(+1 more)" in text


def test_json_omits_missing_values_when_ignore_missing():
    cfg = EnvAuditorConfig(ignore_missing=True)
    result = evaluate_audit(cfg, scan_with(), env_with(EMPTY=""))

    data = json.loads(render_json(result))
    assert data["status"] == "pass"
    assert "missing_values" not in data


def test_reporters_order_diagnostics_deterministically():
    later = diagnostic_with(path="z.py", message="z")
    earlier = diagnostic_with(
        DiagnosticCode.LINE_TOO_LONG,
        path="a.py",
        line=7,
        message="a",
    )
    result = evaluate_audit(
        EnvAuditorConfig(),
        scan_with(diagnostics=(later, earlier)),
        env_with(),
    )

    data = json.loads(render_json(result))
    assert [item["path"] for item in data["diagnostics"]] == ["a.py", "z.py"]

    text = render_text(result, use_color=False)
    assert text.index("a.py") < text.index("z.py")


def test_scan_diagnostics_stay_on_scan_result():
    diagnostic = ScanDiagnostic(
        code=DiagnosticCode.FILE_TOO_LARGE,
        severity="error",
        path="big.py",
        line=None,
        message="file exceeds the 1 MB scan limit",
    )
    result = evaluate_audit(
        EnvAuditorConfig(), scan_with(diagnostics=(diagnostic,)), env_with()
    )

    assert result.scan.diagnostics == (diagnostic,)


def test_audit_result_snapshots_scan_data():
    diagnostic = ScanDiagnostic(
        code=DiagnosticCode.FILE_TOO_LARGE,
        severity="error",
        path="big.py",
        line=None,
        message="file exceeds the 1 MB scan limit",
    )
    scan = scan_with("KEY", diagnostics=(diagnostic,))
    scan.dynamic_refs.append(DynamicRef(file="app.py", line=2, raw="env[key]"))
    scan.skipped_files.append("big.py")
    scan.files_encountered = 4
    scan.supported_files_inspected = 1
    scan.supported_files_skipped = 1
    scan.symlinks_ignored = 1
    scan.unsupported_files = 1
    result = evaluate_audit(EnvAuditorConfig(), scan, env_with(KEY="value"))

    scan.references["KEY"].append(Occurrence(file="other.py", line=9))
    scan.references["LATE"] = [Occurrence(file="other.py", line=10)]
    scan.dynamic_refs.clear()
    scan.skipped_files.clear()
    scan.diagnostics.clear()
    scan.files_encountered = 0
    scan.supported_files_inspected = 0
    scan.supported_files_skipped = 0
    scan.symlinks_ignored = 0
    scan.unsupported_files = 0

    assert result.scan.references == {"KEY": (Occurrence(file="app.py", line=1),)}
    assert result.scan.all_keys == frozenset({"KEY"})
    assert len(result.scan.dynamic_refs) == 1
    assert result.scan.skipped_files == ("big.py",)
    assert result.scan.diagnostics == (diagnostic,)
    assert result.scan.files_encountered == 4
    assert result.scan.supported_files_inspected == 1
    assert result.scan.supported_files_skipped == 1
    assert result.scan.symlinks_ignored == 1
    assert result.scan.unsupported_files == 1


def test_audit_result_scan_snapshot_is_immutable():
    diagnostic = ScanDiagnostic(
        code=DiagnosticCode.FILE_TOO_LARGE,
        severity="error",
        path="big.py",
        line=None,
        message="file exceeds the 1 MB scan limit",
    )
    scan = scan_with("KEY", diagnostics=(diagnostic,))
    scan.dynamic_refs.append(DynamicRef(file="app.py", line=2, raw="env[key]"))
    scan.skipped_files.append("big.py")
    result = evaluate_audit(EnvAuditorConfig(), scan, env_with(KEY="value"))

    with pytest.raises(FrozenInstanceError):
        result.status = AuditStatus.FAIL  # type: ignore[misc]
    with pytest.raises(TypeError):
        result.scan.references["NEW"] = ()  # type: ignore[index]
    with pytest.raises(FrozenInstanceError):
        result.scan.references["KEY"][0].line = 3  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        result.scan.dynamic_refs[0].raw = "changed"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        result.scan.skipped_files.append("other.py")  # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        result.scan.diagnostics.append(diagnostic)  # type: ignore[attr-defined]

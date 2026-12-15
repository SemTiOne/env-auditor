from __future__ import annotations

from pathlib import Path

from env_auditor.audit import AuditStatus, evaluate_audit
from env_auditor.config import EnvAuditorConfig
from env_auditor.models import DiagnosticCode, ScanDiagnostic
from env_auditor.parser import ParsedEnvFile
from env_auditor.scanner import Occurrence, ScanResult


def scan_with(*keys: str, diagnostics: tuple[ScanDiagnostic, ...] = ()) -> ScanResult:
    scan = ScanResult()
    for key in keys:
        scan.references[key] = [Occurrence(file="app.py", line=1)]
    scan.diagnostics.extend(diagnostics)
    return scan


def env_with(**values: str) -> ParsedEnvFile:
    return ParsedEnvFile(path=Path(".env.example"), keys_with_values=values)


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


def test_scan_diagnostics_are_carried_on_the_result():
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

    assert result.diagnostics == (diagnostic,)

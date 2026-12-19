from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from env_auditor.config import EnvAuditorConfig
from env_auditor.differ import DiffResult, diff_keys
from env_auditor.parser import ParsedEnvFile
from env_auditor.scanner import ScanResult, ScanSnapshot


class AuditStatus(str, Enum):
    """Audit verdict used by the exit code and reporters."""

    PASS = "pass"
    FAIL = "fail"
    INCOMPLETE = "incomplete"


_EXIT_CODES: dict[AuditStatus, int] = {
    AuditStatus.PASS: 0,
    AuditStatus.FAIL: 1,
    AuditStatus.INCOMPLETE: 2,
}


@dataclass(frozen=True)
class AuditResult:
    diff: DiffResult
    scan: ScanSnapshot
    status: AuditStatus
    ignore_stale: bool = False
    ignore_missing: bool = False
    ignore_keys: frozenset[str] = frozenset()

    @property
    def exit_code(self) -> int:
        return _EXIT_CODES[self.status]

    @property
    def passed(self) -> bool:
        return self.status is AuditStatus.PASS


def evaluate_audit(
    cfg: EnvAuditorConfig,
    scan: ScanResult,
    parsed_env: ParsedEnvFile,
) -> AuditResult:
    """Compare keys and compute the audit verdict."""
    scan_snapshot = ScanSnapshot.from_scan_result(scan)
    diff = diff_keys(
        code_keys=scan_snapshot.all_keys,
        documented_keys=parsed_env.all_keys,
        empty_keys=parsed_env.empty_keys,
    )
    ignore_keys = frozenset(cfg.ignore_keys) if cfg.ignore_keys else frozenset()

    if cfg.required_keys:
        effective_required = frozenset(cfg.required_keys) - ignore_keys
        required_missing = effective_required - parsed_env.all_keys
        if required_missing:
            diff = DiffResult(
                undocumented=diff.undocumented,
                stale=diff.stale,
                missing_values=diff.missing_values,
                required_missing=required_missing,
            )

    effective_undoc = diff.undocumented - ignore_keys
    effective_stale = diff.stale - ignore_keys
    failing = bool(
        effective_undoc or diff.required_missing or (cfg.strict and effective_stale)
    )
    if scan_snapshot.incomplete:
        status = AuditStatus.INCOMPLETE
    elif failing:
        status = AuditStatus.FAIL
    else:
        status = AuditStatus.PASS

    return AuditResult(
        diff=diff,
        scan=scan_snapshot,
        status=status,
        ignore_stale=cfg.ignore_stale,
        ignore_missing=cfg.ignore_missing,
        ignore_keys=ignore_keys,
    )

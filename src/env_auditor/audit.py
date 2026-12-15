from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from env_auditor.config import EnvAuditorConfig
from env_auditor.differ import DiffResult, diff_keys
from env_auditor.models import ScanDiagnostic
from env_auditor.parser import ParsedEnvFile
from env_auditor.scanner import ScanResult


class AuditStatus(str, Enum):
    """Overall audit outcome shared by the exit code and every reporter."""

    PASS = "pass"
    FAIL = "fail"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True)
class AuditResult:
    """Everything reporters need, including the one computed verdict."""

    diff: DiffResult
    scan: ScanResult
    status: AuditStatus
    exit_code: int
    ignore_stale: bool = False
    ignore_missing: bool = False
    ignore_keys: frozenset[str] = frozenset()
    diagnostics: tuple[ScanDiagnostic, ...] = ()

    @property
    def passed(self) -> bool:
        return self.status is AuditStatus.PASS


def evaluate_audit(
    cfg: EnvAuditorConfig,
    scan: ScanResult,
    parsed_env: ParsedEnvFile,
) -> AuditResult:
    """Compare keys and own the process verdict.

    This is the only place that turns findings into a status and exit code.
    Reporters format this result and never recompute the verdict.
    """
    diff = diff_keys(
        code_keys=scan.all_keys,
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
    if effective_undoc or diff.required_missing:
        exit_code = 1
    elif cfg.strict and effective_stale:
        exit_code = 1
    else:
        exit_code = 0

    status = AuditStatus.PASS if exit_code == 0 else AuditStatus.FAIL
    return AuditResult(
        diff=diff,
        scan=scan,
        status=status,
        exit_code=exit_code,
        ignore_stale=cfg.ignore_stale,
        ignore_missing=cfg.ignore_missing,
        ignore_keys=ignore_keys,
        diagnostics=tuple(scan.diagnostics),
    )

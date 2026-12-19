from __future__ import annotations

import json
from typing import Any

from env_auditor.audit import AuditResult, AuditStatus
from env_auditor.colors import get_colors
from env_auditor.models import ScanDiagnostic


def _ordered_diagnostics(result: AuditResult) -> list[ScanDiagnostic]:
    return sorted(
        result.scan.diagnostics,
        key=lambda d: (d.path, d.line if d.line is not None else -1, d.code.value),
    )


def render_text(result: AuditResult, *, use_color: bool = True) -> str:
    """Render a human-readable audit report."""
    c = get_colors(use_color)
    diff = result.diff
    scan = result.scan
    status = result.status
    ignore_stale = result.ignore_stale
    ignore_missing = result.ignore_missing
    ignore_keys = set(result.ignore_keys)
    lines: list[str] = []
    sep = "─" * 42

    lines.append(f"{c.BOLD}env-auditor{c.RESET} — environment variable audit")
    lines.append(sep)
    lines.append("")

    undoc = sorted(diff.undocumented - ignore_keys)
    req_missing = sorted(diff.required_missing)

    if undoc:
        lines.append(
            f"{c.RED}✗  {len(undoc)} undocumented variable{'s' if len(undoc) != 1 else ''}"
            f" (in code, missing from .env.example){c.RESET}"
        )
        for key in undoc:
            occurrences = scan.references.get(key, [])
            occ_str = ", ".join(f"{o.file}:{o.line}" for o in occurrences[:5])
            if len(occurrences) > 5:
                occ_str += f" (+{len(occurrences) - 5} more)"
            lines.append(f"   {c.BOLD}{key:<30}{c.RESET} {c.DIM}{occ_str}{c.RESET}")
        lines.append("")
    else:
        lines.append(f"{c.GREEN}✓  No undocumented variables{c.RESET}")
        lines.append("")

    if req_missing:
        lines.append(
            f"{c.RED}✗  {len(req_missing)} required variable{'s' if len(req_missing) != 1 else ''}"
            f" missing from env file (required_keys){c.RESET}"
        )
        for key in req_missing:
            lines.append(f"   {c.BOLD}{key}{c.RESET}")
        lines.append("")

    if not ignore_stale:
        stale = sorted(diff.stale - ignore_keys)
        if stale:
            lines.append(
                f"{c.YELLOW}⚠  {len(stale)} stale variable{'s' if len(stale) != 1 else ''}"
                f" (in .env.example, not found in code){c.RESET}"
            )
            for key in stale:
                lines.append(f"   {key}")
            lines.append("")

    if not ignore_missing:
        missing = sorted(diff.missing_values - ignore_keys)
        if missing:
            lines.append(
                f"○  {len(missing)} variable{'s' if len(missing) != 1 else ''} with no"
                f" default value (empty in .env.example)"
            )
            for key in missing:
                lines.append(f"   {key}")
            lines.append("")

    if scan.dynamic_refs:
        n_dyn = len(scan.dynamic_refs)
        lines.append(
            f"{c.CYAN}⚡  {n_dyn} dynamic reference{'s' if n_dyn != 1 else ''}"
            f" (runtime key construction — cannot audit statically){c.RESET}"
        )
        for ref in scan.dynamic_refs:
            lines.append(f"   {c.DIM}{ref.file}:{ref.line}{c.RESET}  →  {ref.raw}")
        lines.append("")

    diagnostics = _ordered_diagnostics(result)
    if diagnostics:
        heading = (
            f"{len(diagnostics)} scan diagnostic{'s' if len(diagnostics) != 1 else ''}"
        )
        if status is AuditStatus.INCOMPLETE:
            heading += " — scan incomplete"
        lines.append(f"{c.YELLOW}⚠  {heading}{c.RESET}")
        for diagnostic in diagnostics:
            location = diagnostic.path
            if diagnostic.line is not None:
                location += f":{diagnostic.line}"
            lines.append(
                f"   {c.BOLD}{diagnostic.code.value}{c.RESET}  "
                f"{c.DIM}{location}{c.RESET}  {diagnostic.message}"
            )
        lines.append("")

    lines.append(sep)

    if status is AuditStatus.PASS:
        result_label = f"{c.GREEN}PASS{c.RESET}"
        exit_note = ""
    elif status is AuditStatus.FAIL:
        result_label = f"{c.RED}FAIL{c.RESET}"
        exit_note = "  (exit code 1)"
    else:
        result_label = f"{c.YELLOW}INCOMPLETE{c.RESET}"
        exit_note = "  (exit code 2)"
    lines.append(f"Result: {result_label}{exit_note}")

    if status is AuditStatus.FAIL and not undoc and not req_missing and ignore_stale:
        # The only other failure condition (--strict + stale vars) is true,
        # but --ignore-stale hid the stale section above. Without this note
        # the report would show FAIL with no visible reason at all.
        lines.append(
            f"{c.DIM}(failed due to stale variables under --strict;"
            f" rerun without --ignore-stale to see them){c.RESET}"
        )

    return "\n".join(lines)


def render_json(result: AuditResult) -> str:
    """Render a machine-readable JSON audit report."""
    diff = result.diff
    scan = result.scan
    status = result.status
    ignore_stale = result.ignore_stale
    ignore_missing = result.ignore_missing
    ignore_keys = set(result.ignore_keys)
    undoc = sorted(diff.undocumented - ignore_keys)
    req_missing = sorted(diff.required_missing)

    undocumented_list = [
        {
            "key": key,
            "occurrences": [
                {"file": o.file, "line": o.line} for o in scan.references.get(key, [])
            ],
        }
        for key in undoc
    ]

    dynamic_list = [
        {"file": r.file, "line": r.line, "raw": r.raw} for r in scan.dynamic_refs
    ]

    diagnostic_list = [
        {
            "code": d.code.value,
            "severity": d.severity,
            "path": d.path,
            "line": d.line,
            "message": d.message,
        }
        for d in _ordered_diagnostics(result)
    ]

    payload: dict[str, Any] = {
        "result": "pass" if status is AuditStatus.PASS else "fail",
        "status": status.value,
        "exit_code": result.exit_code,
        "summary": {
            "undocumented": len(undoc),
            "required_missing": len(req_missing),
            "stale": len(diff.stale - ignore_keys) if not ignore_stale else 0,
            "missing_values": len(diff.missing_values - ignore_keys)
            if not ignore_missing
            else 0,
            "dynamic_refs": len(scan.dynamic_refs),
        },
        "undocumented": undocumented_list,
        "required_missing": req_missing,
    }

    if not ignore_stale:
        payload["stale"] = sorted(diff.stale - ignore_keys)
    if not ignore_missing:
        payload["missing_values"] = sorted(diff.missing_values - ignore_keys)

    if status is AuditStatus.FAIL and not undoc and not req_missing and ignore_stale:
        payload["note"] = (
            "Failed due to stale variables under --strict; rerun without "
            "--ignore-stale to see them (suppressed from this output)."
        )

    payload["dynamic_refs"] = dynamic_list
    payload["diagnostics"] = diagnostic_list

    return json.dumps(payload, indent=2)

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import replace
from pathlib import Path
from stat import S_ISDIR, S_ISREG
from typing import NoReturn

from env_auditor import __version__
from env_auditor.audit import evaluate_audit
from env_auditor.colors import supports_color
from env_auditor.config import (
    ConfigError,
    EnvAuditorConfig,
    load_config,
    load_config_from_file,
    merge_cli_into_config,
)
from env_auditor.models import DiagnosticCode, ScanDiagnostic
from env_auditor.parser import parse_env_files
from env_auditor.reporter import render_json, render_text
from env_auditor.scanner import sanitize_raw, scan_directory

# ──────────────────────────────────────────────────────────────────────────────
# Argument parser
# ──────────────────────────────────────────────────────────────────────────────


def _build_parser() -> argparse.ArgumentParser:
    """Build and return the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="env-auditor",
        description="Audit environment variable consistency across a codebase.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        add_help=False,
    )
    parser.add_argument(
        "path",
        metavar="PATH",
        nargs="?",
        default=".",
        help="Root directory to scan. Defaults to current directory.",
    )
    parser.add_argument(
        "--env",
        metavar="FILE",
        action="append",
        dest="env_files",
        default=None,
        help=(
            "Env file(s) to treat as source of truth. "
            "Can be specified multiple times. Default: .env.example"
        ),
    )
    parser.add_argument(
        "--ignore-stale",
        action="store_true",
        default=False,
        help="Do not report stale variables.",
    )
    parser.add_argument(
        "--ignore-missing",
        action="store_true",
        default=False,
        help="Do not report variables with empty values.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default=None,
        dest="output_format",
        help="Output format. Default: text",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        default=False,
        help="Disable ANSI color output.",
    )
    parser.add_argument(
        "--exclude",
        metavar="DIR",
        action="append",
        dest="exclude_dirs",
        default=None,
        help=(
            "Additional directories to exclude from scanning. "
            "Can be specified multiple times."
        ),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        default=False,
        help="Exit 1 on stale variables too, not just undocumented ones.",
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        default=None,
        help="Path to config file. Default: auto-discover .env-auditorrc in scan root.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"env-auditor {__version__}",
    )
    parser.add_argument(
        "-h",
        "--help",
        action="help",
        help="Show this message and exit.",
    )
    return parser


# ──────────────────────────────────────────────────────────────────────────────
# Path validation
# ──────────────────────────────────────────────────────────────────────────────


class _InputPathError(Exception):
    """A preflight path resolution failure tied to a specific input path."""

    def __init__(self, path: Path, cause: Exception) -> None:
        super().__init__(str(cause))
        self.path = path
        self.cause = cause


def _resolve_scan_root(raw_path: str) -> tuple[Path, Exception | None]:
    """Resolve the scan root directory.

    Resolution failures are returned to the audit pipeline so the scanner can
    report them as structured ``INPUT_PATH_INVALID`` diagnostics instead of
    aborting before a report is rendered.

    Args:
        raw_path: Raw path string from CLI argument.

    Returns:
        ``(resolved_path, None)`` on success, otherwise the unresolved path and
        the exception raised by resolution.
    """
    try:
        return Path(raw_path).resolve(), None
    except (OSError, ValueError, RuntimeError) as exc:
        return Path(raw_path), exc


def _probe_scan_root(path: Path) -> tuple[bool, Exception | None]:
    """Return whether *path* is a directory, plus any access error.

    ``Path.is_dir()`` lets permission errors propagate on Python < 3.14, so
    check ``stat()`` directly and keep the exception for the report.
    """
    try:
        return S_ISDIR(path.stat().st_mode), None
    except (OSError, ValueError) as exc:
        return False, exc


def _resolve_env_files(raw_files: list[str], scan_root: Path) -> list[Path]:
    """Resolve and validate env file paths, warning on missing files.

    Args:
        raw_files: Raw file path strings from CLI or config.
        scan_root: Resolved scan root used for relative path resolution.

    Returns:
        List of resolved Paths for files that exist.

    Raises:
        OSError, ValueError, RuntimeError: If a path cannot be resolved or
            accessed. Callers report these as incomplete-scan diagnostics.
    """
    paths: list[Path] = []
    for raw in raw_files:
        p = Path(raw)
        if not p.is_absolute():
            p = scan_root / p
        try:
            resolved = p.resolve()
        except (OSError, ValueError, RuntimeError) as exc:
            raise _InputPathError(p, exc) from exc
        try:
            mode = resolved.stat().st_mode
        except (FileNotFoundError, NotADirectoryError):
            print(
                f"env-auditor: warning: env file not found: {resolved}",
                file=sys.stderr,
            )
            continue
        if not S_ISREG(mode):
            _die(f"Env path is not a file: {resolved}")
        paths.append(resolved)
    return paths


def _resolve_exclude_dirs(raw_dirs: list[str], scan_root: Path) -> list[Path]:
    """Resolve --exclude paths, rejecting any that escape the scan root.

    Security: path traversal is rejected — each resolved path must be
    a descendant of scan_root. Newlines are stripped from raw input to
    prevent log injection.

    Args:
        raw_dirs: Raw directory strings from CLI or config.
        scan_root: Resolved absolute scan root.

    Returns:
        List of resolved absolute Paths within scan_root.

    Raises:
        OSError, ValueError, RuntimeError: If a path cannot be resolved.
            Callers report these as incomplete-scan diagnostics.
    """
    resolved_list: list[Path] = []
    for raw in raw_dirs:
        # Strip newlines to prevent log/terminal injection via crafted input
        raw_safe = re.sub(r"[\r\n]", "", raw)
        p = Path(raw_safe)
        if not p.is_absolute():
            p = scan_root / p
        try:
            resolved = p.resolve()
        except (OSError, ValueError, RuntimeError) as exc:
            raise _InputPathError(p, exc) from exc
        try:
            resolved.relative_to(scan_root)
        except ValueError:
            _die(
                f"Excluded path '{raw_safe}' resolves to '{resolved}', "
                f"which is outside scan root '{scan_root}'. "
                f"Path traversal rejected."
            )
        resolved_list.append(resolved)
    return resolved_list


def _die(msg: str) -> NoReturn:
    """Print an error to stderr and exit with code 2 (tool/config error)."""
    print(f"env-auditor: error: {msg}", file=sys.stderr)
    sys.exit(2)


def _project_path(path: Path, scan_root: Path) -> str:
    """Return a sanitized project-relative path, or the basename if outside root."""
    candidate = path
    if not candidate.is_absolute():
        candidate = scan_root / candidate
    try:
        relative = str(candidate.relative_to(scan_root))
    except ValueError:
        relative = candidate.name or "."
    return sanitize_raw(relative)


def _preflight_diagnostic(
    exc: Exception,
    scan_root: Path,
    path: str | None = None,
) -> ScanDiagnostic:
    """Build a structured INPUT_PATH_INVALID diagnostic for a preflight failure."""
    if isinstance(exc, _InputPathError):
        return _preflight_diagnostic(
            exc.cause, scan_root, _project_path(exc.path, scan_root)
        )
    if isinstance(exc, ConfigError):
        location = _project_path(exc.path, scan_root)
        message = str(exc)
    elif isinstance(exc, OSError):
        location = path
        if location is None:
            filename = exc.filename
            if isinstance(filename, str) and filename:
                location = _project_path(Path(filename), scan_root)
            else:
                location = "."
        message = f"cannot access input path: {exc.strerror or type(exc).__name__}"
    else:
        location = path or "."
        message = "cannot resolve input path"
    return ScanDiagnostic(
        code=DiagnosticCode.INPUT_PATH_INVALID,
        severity="error",
        path=location,
        line=None,
        message=message,
    )


# ──────────────────────────────────────────────────────────────────────────────
# Config loading
# ──────────────────────────────────────────────────────────────────────────────


def _build_config(
    args: argparse.Namespace,
    scan_root: Path,
    *,
    root_usable: bool = True,
) -> tuple[EnvAuditorConfig, ScanDiagnostic | None]:
    """Load config file and apply CLI overrides on top.

    Config file is auto-discovered in scan_root unless ``--config`` is given.
    CLI flags always win over config file values.

    Args:
        args: Parsed CLI arguments.
        scan_root: Resolved scan root.
        root_usable: Whether scan_root resolved to an accessible directory.
            When False, config files are skipped so the invalid scan root is
            reported instead of a config failure inside it.

    Returns:
        Final merged EnvAuditorConfig and an INPUT_PATH_INVALID diagnostic when
        config discovery could not complete. Config failures fall back to
        defaults plus CLI overrides so the audit pipeline can still render an
        INCOMPLETE report.
    """
    cfg = EnvAuditorConfig()
    preflight_diagnostic: ScanDiagnostic | None = None
    config_path: Path | None = None
    raw_config_path: Path | None = None
    try:
        if root_usable:
            if args.config:
                raw_config_path = Path(args.config)
                config_path = raw_config_path.resolve()
                try:
                    mode = config_path.stat().st_mode
                except (FileNotFoundError, NotADirectoryError):
                    _die(f"Config file not found: {config_path}")
                if not S_ISREG(mode):
                    _die(f"Config file not found: {config_path}")
                cfg = load_config_from_file(config_path)
            else:
                cfg = load_config(scan_root)
    except ConfigError as exc:
        cfg = EnvAuditorConfig()
        preflight_diagnostic = _preflight_diagnostic(exc, scan_root)
    except (OSError, ValueError, RuntimeError) as exc:
        cfg = EnvAuditorConfig()
        if config_path is not None:
            location = _project_path(config_path, scan_root)
        elif raw_config_path is not None:
            location = _project_path(raw_config_path, scan_root)
        else:
            location = "."
        preflight_diagnostic = _preflight_diagnostic(exc, scan_root, location)

    merged = merge_cli_into_config(
        cfg,
        env_files=args.env_files,
        exclude_dirs=args.exclude_dirs,
        ignore_stale=args.ignore_stale or None,
        ignore_missing=args.ignore_missing or None,
        strict=args.strict or None,
        output_format=getattr(args, "output_format", None),
    )
    return merged, preflight_diagnostic


# ──────────────────────────────────────────────────────────────────────────────
# Audit pipeline
# ──────────────────────────────────────────────────────────────────────────────


def _run_audit(
    scan_root: Path,
    cfg: EnvAuditorConfig,
    use_color: bool,
    *,
    root_usable: bool = True,
    input_path_error: Exception | None = None,
    preflight_diagnostic: ScanDiagnostic | None = None,
) -> tuple[int, str]:
    """Execute the full audit pipeline.

    Args:
        scan_root: Resolved absolute path to scan, or the raw path when
            resolution failed.
        cfg: Merged configuration.
        use_color: Whether to emit ANSI color codes in text output.
        root_usable: Whether scan_root resolved to an accessible directory.
        input_path_error: Resolution failure for the scan root, if any.
        preflight_diagnostic: Structured diagnostic for a config or input path
            failure before scanning, if any.

    Returns:
        ``(exit_code, rendered_output)`` tuple.
    """
    env_paths: list[Path] = []
    extra_exclude: list[Path] = []
    preflight: list[ScanDiagnostic] = (
        [preflight_diagnostic] if preflight_diagnostic is not None else []
    )
    if input_path_error is None and not preflight and root_usable:
        try:
            env_paths = _resolve_env_files(cfg.env_files, scan_root)
        except (_InputPathError, OSError, ValueError, RuntimeError) as exc:
            preflight = [_preflight_diagnostic(exc, scan_root)]
        else:
            if not env_paths:
                print(
                    "env-auditor: warning: no env files found; "
                    "all code references will be reported as undocumented.",
                    file=sys.stderr,
                )

            if cfg.exclude_dirs:
                try:
                    extra_exclude = _resolve_exclude_dirs(cfg.exclude_dirs, scan_root)
                except (_InputPathError, OSError, ValueError, RuntimeError) as exc:
                    preflight = [_preflight_diagnostic(exc, scan_root)]

    parsed_env = parse_env_files([])
    if input_path_error is None and not preflight:
        env_read_errors: list[tuple[Path, OSError]] = []
        parsed_env = parse_env_files(
            env_paths,
            on_read_error=lambda path, exc: env_read_errors.append((path, exc)),
        )
        if env_read_errors:
            preflight = [
                _preflight_diagnostic(
                    error,
                    scan_root,
                    _project_path(error_path, scan_root),
                )
                for error_path, error in env_read_errors
            ]

    scan_result = scan_directory(
        scan_root,
        extra_exclude=extra_exclude or None,
        input_path_error=input_path_error,
        preflight_diagnostics=preflight,
    )
    for diagnostic in scan_result.diagnostics:
        print(
            f"env-auditor: {diagnostic.severity}: {diagnostic.message}",
            file=sys.stderr,
        )

    if any(
        diagnostic.code is DiagnosticCode.INPUT_PATH_INVALID
        for diagnostic in scan_result.diagnostics
    ):
        # Preflight aborted before the source scan, so findings derived from
        # partial env data would be unproven.
        parsed_env = parse_env_files([])
        eval_cfg = replace(cfg, required_keys=[])
    else:
        eval_cfg = cfg

    result = evaluate_audit(eval_cfg, scan_result, parsed_env)

    fmt = cfg.output_format or "text"
    if fmt == "json":
        output = render_json(result)
    else:
        output = render_text(result, use_color=use_color)

    return result.exit_code, output


# ──────────────────────────────────────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> None:
    """Parse arguments, run the audit, and exit with the appropriate code.

    Exit codes:
        0 — clean
        1 — undocumented variables found (or stale with --strict)
        2 — tool or configuration error, or materially incomplete scan
    """
    # Force UTF-8 for stdout/stderr regardless of platform locale. Without
    # this, Windows defaults non-console output (piped, redirected to a
    # file, or captured by a CI runner) to the system's legacy codepage,
    # commonly cp1252, which cannot encode the ✓/✗/⚠/─ characters used
    # throughout the report. The tool would crash with UnicodeEncodeError
    # on `print(output)` below any time its output isn't going straight to
    # a real Windows Terminal/console. This affects real Windows users, not
    # just CI: `env-auditor . > report.txt` or `env-auditor . | tee log`
    # would crash the same way.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except (AttributeError, ValueError, OSError):
                pass  # best-effort, never let this crash the tool itself

    parser = _build_parser()
    args = parser.parse_args(argv)

    use_color = (not args.no_color) and supports_color()

    scan_root, input_path_error = _resolve_scan_root(args.path)
    root_usable, root_error = (
        _probe_scan_root(scan_root) if input_path_error is None else (False, None)
    )
    root_diagnostic = (
        _preflight_diagnostic(root_error, scan_root, ".")
        if root_error is not None
        else None
    )
    cfg, config_diagnostic = _build_config(args, scan_root, root_usable=root_usable)

    exit_code, output = _run_audit(
        scan_root,
        cfg,
        use_color,
        root_usable=root_usable,
        input_path_error=input_path_error,
        preflight_diagnostic=root_diagnostic or config_diagnostic,
    )
    print(output)
    sys.exit(exit_code)

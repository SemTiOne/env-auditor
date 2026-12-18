from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import NoReturn

from env_auditor import __version__
from env_auditor.audit import evaluate_audit
from env_auditor.colors import supports_color
from env_auditor.config import (
    EnvAuditorConfig,
    load_config,
    load_config_from_file,
    merge_cli_into_config,
)
from env_auditor.parser import parse_env_files
from env_auditor.reporter import render_json, render_text
from env_auditor.scanner import scan_directory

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


def _resolve_env_files(raw_files: list[str], scan_root: Path) -> list[Path]:
    """Resolve and validate env file paths, warning on missing files.

    Args:
        raw_files: Raw file path strings from CLI or config.
        scan_root: Resolved scan root used for relative path resolution.

    Returns:
        List of resolved Paths for files that exist.

    Raises:
        OSError, ValueError, RuntimeError: If a path cannot be resolved.
            Callers report these as incomplete-scan diagnostics.
    """
    paths: list[Path] = []
    for raw in raw_files:
        p = Path(raw)
        if not p.is_absolute():
            p = scan_root / p
        resolved = p.resolve()
        if not resolved.exists():
            print(
                f"env-auditor: warning: env file not found: {resolved}",
                file=sys.stderr,
            )
            continue
        if not resolved.is_file():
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
        resolved = p.resolve()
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


# ──────────────────────────────────────────────────────────────────────────────
# Config loading
# ──────────────────────────────────────────────────────────────────────────────


def _build_config(
    args: argparse.Namespace, scan_root: Path
) -> tuple[EnvAuditorConfig, Exception | None]:
    """Load config file and apply CLI overrides on top.

    Config file is auto-discovered in scan_root unless ``--config`` is given.
    CLI flags always win over config file values.

    Args:
        args: Parsed CLI arguments.
        scan_root: Resolved scan root.

    Returns:
        Final merged EnvAuditorConfig and a filesystem access or resolution
        error when config discovery could not complete. Such errors fall back
        to defaults so the audit pipeline can still render an INCOMPLETE report.
    """
    config_error: Exception | None = None
    try:
        if args.config:
            config_path = Path(args.config).resolve()
            if not config_path.is_file():
                _die(f"Config file not found: {config_path}")
            cfg = load_config_from_file(config_path)
        else:
            cfg = load_config(scan_root)
    except (OSError, ValueError, RuntimeError) as exc:
        cfg = EnvAuditorConfig()
        config_error = exc

    merged = merge_cli_into_config(
        cfg,
        env_files=args.env_files,
        exclude_dirs=args.exclude_dirs,
        ignore_stale=args.ignore_stale or None,
        ignore_missing=args.ignore_missing or None,
        strict=args.strict or None,
        output_format=getattr(args, "output_format", None),
    )
    return merged, config_error


# ──────────────────────────────────────────────────────────────────────────────
# Audit pipeline
# ──────────────────────────────────────────────────────────────────────────────


def _run_audit(
    scan_root: Path,
    cfg: EnvAuditorConfig,
    use_color: bool,
    *,
    input_path_error: Exception | None = None,
    access_error: Exception | None = None,
) -> tuple[int, str]:
    """Execute the full audit pipeline.

    Args:
        scan_root: Resolved absolute path to scan, or the raw path when
            resolution failed.
        cfg: Merged configuration.
        use_color: Whether to emit ANSI color codes in text output.
        input_path_error: Resolution failure for the scan root, if any.
        access_error: Filesystem access or resolution failure during config
            or env-file discovery before scanning, if any.

    Returns:
        ``(exit_code, rendered_output)`` tuple.
    """
    env_paths: list[Path] = []
    extra_exclude: list[Path] = []
    if input_path_error is None and access_error is None:
        try:
            env_paths = _resolve_env_files(cfg.env_files, scan_root)
        except (OSError, ValueError, RuntimeError) as exc:
            access_error = exc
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
                except (OSError, ValueError, RuntimeError) as exc:
                    access_error = exc

    parsed_env = parse_env_files([])
    if input_path_error is None and access_error is None:
        env_read_errors: list[OSError] = []
        parsed_env = parse_env_files(
            env_paths,
            on_read_error=lambda _path, exc: env_read_errors.append(exc),
        )
        if env_read_errors:
            access_error = env_read_errors[0]

    scan_result = scan_directory(
        scan_root,
        extra_exclude=extra_exclude or None,
        input_path_error=input_path_error,
        access_error=access_error,
    )
    for diagnostic in scan_result.diagnostics:
        print(
            f"env-auditor: {diagnostic.severity}: {diagnostic.message}",
            file=sys.stderr,
        )

    result = evaluate_audit(cfg, scan_result, parsed_env)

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
    cfg, config_error = _build_config(args, scan_root)

    exit_code, output = _run_audit(
        scan_root,
        cfg,
        use_color,
        input_path_error=input_path_error,
        access_error=config_error,
    )
    print(output)
    sys.exit(exit_code)

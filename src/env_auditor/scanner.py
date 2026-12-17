from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from env_auditor.models import DiagnosticCode, ScanDiagnostic
from env_auditor.patterns import (
    DOCKERFILE_PATTERN,
    EXTENSION_MAP,
    SHELL_NOISE,
    LanguagePattern,
)

# Skip files larger than this (bytes) to avoid memory issues
FILE_SIZE_LIMIT = 1 * 1024 * 1024  # 1 MB

# Skip config/auxiliary files larger than this
AUX_FILE_SIZE_LIMIT = 512 * 1024  # 512 KB

# Maximum line length to scan — protects against ReDoS on pathological input
MAX_LINE_LENGTH = 2000

# Cap occurrences stored per key — prevents unbounded memory on repos with
# thousands of references to the same variable.
MAX_OCCURRENCES_PER_KEY = 100

# Pre-compiled constant — validates that a matched name is a real env var identifier.
# Uppercase only, starts with a letter, digits and underscores allowed.
_VALID_VAR_RE: re.Pattern[str] = re.compile(r"^[A-Z][A-Z0-9_]*$")

# Matches any ANSI escape sequence or non-printable control character.
# Used to sanitize raw dynamic references before printing to the terminal.
_ANSI_AND_CTRL_RE: re.Pattern[str] = re.compile(
    r"\x1b\[[0-9;]*[A-Za-z]"  # ANSI CSI sequences  e.g. \x1b[31m
    r"|\x1b[()][AB012]"  # ANSI character set  e.g. \x1b(B
    r"|\x1b[^[]"  # Other ESC sequences
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\r\n]"  # Control chars incl CR+LF (CRLF injection)
)

# Default directories to always skip
DEFAULT_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".env",
        "dist",
        "build",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        "coverage",
        ".coverage",
    }
)


@dataclass(frozen=True)
class Occurrence:
    """A single location where an env var was referenced."""

    file: str
    line: int


@dataclass(frozen=True)
class DynamicRef:
    """A dynamic env var reference that cannot be statically audited."""

    file: str
    line: int
    raw: str  # Sanitized — ANSI/control chars stripped before storage


@dataclass
class ScanResult:
    """Aggregated result from scanning a directory."""

    # key -> list of occurrences (capped at MAX_OCCURRENCES_PER_KEY)
    references: dict[str, list[Occurrence]] = field(default_factory=dict)
    dynamic_refs: list[DynamicRef] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)
    diagnostics: list[ScanDiagnostic] = field(default_factory=list)

    @property
    def all_keys(self) -> frozenset[str]:
        """All env var names found in source code."""
        return frozenset(self.references.keys())

    @property
    def incomplete(self) -> bool:
        return any(d.severity == "error" for d in self.diagnostics)


@dataclass(frozen=True)
class ScanSnapshot:
    """Immutable copy of scan data captured at evaluation time."""

    references: Mapping[str, tuple[Occurrence, ...]]
    dynamic_refs: tuple[DynamicRef, ...]
    skipped_files: tuple[str, ...]
    diagnostics: tuple[ScanDiagnostic, ...]

    @classmethod
    def from_scan_result(cls, scan: ScanResult) -> ScanSnapshot:
        return cls(
            references=MappingProxyType(
                {
                    key: tuple(occurrences)
                    for key, occurrences in scan.references.items()
                }
            ),
            dynamic_refs=tuple(scan.dynamic_refs),
            skipped_files=tuple(scan.skipped_files),
            diagnostics=tuple(scan.diagnostics),
        )

    @property
    def all_keys(self) -> frozenset[str]:
        return frozenset(self.references)

    @property
    def incomplete(self) -> bool:
        return any(d.severity == "error" for d in self.diagnostics)


def sanitize_raw(text: str) -> str:
    """Strip ANSI escape sequences and control characters from *text*.

    Prevents terminal injection when dynamic reference raw content is
    printed to the user's terminal.

    Args:
        text: Raw string potentially containing escape sequences.

    Returns:
        Sanitized string safe to print.
    """
    return _ANSI_AND_CTRL_RE.sub("", text)


def scan_directory(
    root: Path,
    extra_exclude: list[Path] | None = None,
) -> ScanResult:
    """Walk *root* recursively and extract all env var references.

    Security guarantees:
    - Symlinks are never followed (followlinks=False).
    - Unsupported file types are ignored before any size or read check.
    - Files over 1 MB are skipped and recorded as FILE_TOO_LARGE diagnostics.
    - Lines over 2000 characters are skipped and recorded as LINE_TOO_LONG.
    - Unreadable, undecodable, or untraversable inputs are recorded as
      diagnostics instead of being treated as clean.
    - No file is imported, eval'd, or executed; all reading is raw text.
    - Dynamic reference raw content is sanitized before storage (ANSI injection).
    - Occurrences per key are capped to prevent unbounded memory use.
    - ``extra_exclude`` paths must be within root (enforced by caller).

    Args:
        root: Resolved absolute path to scan root.
        extra_exclude: Additional resolved absolute paths to exclude.

    Returns:
        ScanResult containing references, dynamic refs, and diagnostics for
        anything the scanner could not inspect. Rendering those diagnostics
        to the user is the CLI's responsibility.
    """
    excluded_names: set[str] = set(DEFAULT_SKIP_DIRS)
    excluded_abs: set[Path] = set()

    if extra_exclude:
        for excl in extra_exclude:
            # Register the exact resolved path only.  Previously we also called
            # excluded_names.add(excl.name), which caused every directory with
            # the same basename to be skipped anywhere in the tree (e.g.
            # --exclude src/vendor would also exclude root/vendor, lib/vendor).
            excluded_abs.add(excl)

    gitignore_dirs, gitignore_diagnostic = _load_gitignore_dirs(root)
    excluded_names.update(gitignore_dirs)

    result = ScanResult()
    if gitignore_diagnostic is not None:
        result.diagnostics.append(gitignore_diagnostic)

    def on_walk_error(error: OSError) -> None:
        filename = error.filename
        if isinstance(filename, str) and filename:
            path = _rel(Path(filename), root)
        else:
            path = "."
        result.diagnostics.append(
            ScanDiagnostic(
                code=DiagnosticCode.TRAVERSAL_ERROR,
                severity="error",
                path=path,
                line=None,
                message=f"cannot traverse {path}: {_error_reason(error)}",
            )
        )

    for dirpath_str, dirnames, filenames in os.walk(
        str(root), followlinks=False, onerror=on_walk_error
    ):
        dirpath = Path(dirpath_str)

        # Prune excluded directories in-place so os.walk doesn't descend
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in excluded_names
            and not _is_symlink(dirpath / d)
            and (dirpath / d) not in excluded_abs
        )

        for filename in sorted(filenames):
            filepath = dirpath / filename

            # Never follow symlinks
            if _is_symlink(filepath):
                continue

            _scan_file(filepath, root, result)

    return result


def _scan_file(filepath: Path, root: Path, result: ScanResult) -> None:
    """Scan a single file and accumulate results into *result*.

    Handles all I/O errors per-file — a single unreadable file never
    aborts the overall scan.

    Args:
        filepath: Absolute path to the file to scan.
        root: Scan root, used to compute relative paths for reporting.
        result: Mutable scan result to accumulate into.
    """
    # Guard: applicable patterns exist for this file type
    patterns = _get_patterns(filepath)
    if not patterns:
        return

    rel = _rel(filepath, root)

    # Guard: file size
    try:
        size = filepath.stat().st_size
    except OSError as exc:
        result.skipped_files.append(rel)
        result.diagnostics.append(
            ScanDiagnostic(
                code=DiagnosticCode.FILE_UNREADABLE,
                severity="error",
                path=rel,
                line=None,
                message=f"cannot stat {rel}: {_error_reason(exc)}",
            )
        )
        return

    if size > FILE_SIZE_LIMIT:
        result.skipped_files.append(rel)
        result.diagnostics.append(
            ScanDiagnostic(
                code=DiagnosticCode.FILE_TOO_LARGE,
                severity="error",
                path=rel,
                line=None,
                message=f"skipping {rel} (size {size} bytes exceeds 1 MB limit)",
            )
        )
        return

    # Guard: readable and valid UTF-8
    try:
        content = filepath.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        result.skipped_files.append(rel)
        result.diagnostics.append(
            ScanDiagnostic(
                code=DiagnosticCode.FILE_INVALID_ENCODING,
                severity="error",
                path=rel,
                line=None,
                message=f"cannot decode {rel} as UTF-8: {exc.reason}",
            )
        )
        return
    except OSError as exc:
        result.skipped_files.append(rel)
        result.diagnostics.append(
            ScanDiagnostic(
                code=DiagnosticCode.FILE_UNREADABLE,
                severity="error",
                path=rel,
                line=None,
                message=f"cannot read {rel}: {_error_reason(exc)}",
            )
        )
        return

    lines = content.splitlines()

    for lineno, line in enumerate(lines, start=1):
        # ReDoS protection: skip pathologically long lines
        if len(line) > MAX_LINE_LENGTH:
            result.diagnostics.append(
                ScanDiagnostic(
                    code=DiagnosticCode.LINE_TOO_LONG,
                    severity="error",
                    path=rel,
                    line=lineno,
                    message=f"line exceeds the {MAX_LINE_LENGTH} character scan limit",
                )
            )
            continue

        for lang_pattern in patterns:
            # If this LanguagePattern scopes itself to certain line shapes
            # (e.g. Docker's ENV/ARG-only patterns), skip lines that don't
            # match, prevents e.g. Docker's KEY= continuation pattern from
            # firing on RUN/LABEL/CMD lines that contain shell-local
            # KEY=value assignments unrelated to container env vars.
            if lang_pattern.line_filter and not lang_pattern.line_filter.match(line):
                continue

            # Static patterns — extract named env var keys
            for regex in lang_pattern.static_patterns:
                for match in regex.finditer(line):
                    key = match.group(1)
                    if not _VALID_VAR_RE.match(key):
                        continue
                    # Filter well-known shell builtins from shell files
                    if lang_pattern.name == "Shell" and key in SHELL_NOISE:
                        continue
                    existing = result.references.setdefault(key, [])
                    # Cap occurrences to avoid unbounded memory on huge repos
                    if len(existing) < MAX_OCCURRENCES_PER_KEY:
                        existing.append(Occurrence(file=rel, line=lineno))

            # Dynamic patterns — flag for manual review
            for regex in lang_pattern.dynamic_patterns:
                for match in regex.finditer(line):
                    # Sanitize raw content before storage — prevents ANSI injection
                    raw = sanitize_raw(match.group(0).strip())
                    result.dynamic_refs.append(
                        DynamicRef(file=rel, line=lineno, raw=raw)
                    )


def _rel(filepath: Path, root: Path) -> str:
    """Return the path of *filepath* relative to *root* as a string."""
    try:
        return str(filepath.relative_to(root))
    except ValueError:
        return str(filepath)


def _error_reason(exc: OSError) -> str:
    """Return a stable, path-free error detail for diagnostics."""
    return exc.strerror or str(exc) or type(exc).__name__


def _get_patterns(filepath: Path) -> list[LanguagePattern]:
    """Return applicable LanguagePattern objects for *filepath*, or empty list."""
    name = filepath.name
    if name in ("Dockerfile", "dockerfile") or name.startswith("Dockerfile."):
        return [DOCKERFILE_PATTERN]
    return EXTENSION_MAP.get(filepath.suffix.lower(), [])


def _is_symlink(path: Path) -> bool:
    """Return True if *path* is a symlink. Never raises."""
    try:
        return path.is_symlink()
    except OSError:
        return False


def _load_gitignore_dirs(root: Path) -> tuple[set[str], ScanDiagnostic | None]:
    """Parse top-level .gitignore and return simple directory names to skip.

    Best-effort only — handles bare directory names, not globs or negations.
    Skips the file if it exceeds the auxiliary file size limit.

    Args:
        root: Project root containing the .gitignore file.

    Returns:
        Set of simple directory name strings and an optional diagnostic when
        the .gitignore file is too large to inspect.
    """
    gitignore = root / ".gitignore"
    names: set[str] = set()
    if not gitignore.is_file():
        return names, None
    try:
        if gitignore.stat().st_size > AUX_FILE_SIZE_LIMIT:
            diagnostic = ScanDiagnostic(
                code=DiagnosticCode.GITIGNORE_TOO_LARGE,
                severity="warning",
                path=".gitignore",
                line=None,
                message=(
                    f".gitignore exceeds {AUX_FILE_SIZE_LIMIT // 1024} KB, "
                    "skipping gitignore parsing"
                ),
            )
            return names, diagnostic
        for line in gitignore.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            line = line.strip()
            if not line or line.startswith(("#", "!")):
                continue
            line = line.rstrip("/")
            if "/" not in line and "*" not in line:
                names.add(line)
    except OSError:
        pass
    return names, None

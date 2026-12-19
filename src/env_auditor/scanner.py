from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping, Sequence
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
    files_encountered: int = 0
    supported_files_inspected: int = 0
    supported_files_skipped: int = 0
    symlinks_ignored: int = 0
    unsupported_files: int = 0

    @property
    def all_keys(self) -> frozenset[str]:
        """All env var names found in source code."""
        return frozenset(self.references.keys())


@dataclass(frozen=True)
class ScanSnapshot:
    """Immutable copy of scan data captured at evaluation time."""

    references: Mapping[str, tuple[Occurrence, ...]]
    dynamic_refs: tuple[DynamicRef, ...]
    skipped_files: tuple[str, ...]
    diagnostics: tuple[ScanDiagnostic, ...]
    files_encountered: int
    supported_files_inspected: int
    supported_files_skipped: int
    symlinks_ignored: int
    unsupported_files: int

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
            files_encountered=scan.files_encountered,
            supported_files_inspected=scan.supported_files_inspected,
            supported_files_skipped=scan.supported_files_skipped,
            symlinks_ignored=scan.symlinks_ignored,
            unsupported_files=scan.unsupported_files,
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


def _input_access_diagnostic(exc: Exception, path: str = ".") -> ScanDiagnostic:
    """Build an INPUT_PATH_INVALID diagnostic for a filesystem access failure."""
    message = (
        f"cannot access input path: {_error_reason(exc)}"
        if isinstance(exc, OSError)
        else "cannot resolve input path"
    )
    return ScanDiagnostic(
        code=DiagnosticCode.INPUT_PATH_INVALID,
        severity="error",
        path=path,
        line=None,
        message=message,
    )


def scan_directory(
    root: Path,
    extra_exclude: list[Path] | None = None,
    *,
    input_path_error: Exception | None = None,
    preflight_diagnostics: Sequence[ScanDiagnostic] = (),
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
        root: Resolved absolute path to scan root, or the raw path when
            resolution failed.
        extra_exclude: Additional resolved absolute paths to exclude.
        input_path_error: Resolution failure from the caller. When provided,
            it is reported as INPUT_PATH_INVALID without accessing *root*.
        preflight_diagnostics: Structured diagnostics from the caller for
            config or input path failures before scanning. When non-empty,
            they are included in the result without accessing *root*.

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

    result = ScanResult()

    if input_path_error is not None:
        message = "cannot resolve input path"
        if isinstance(input_path_error, OSError):
            message = f"{message}: {_error_reason(input_path_error)}"
        result.diagnostics.append(
            ScanDiagnostic(
                code=DiagnosticCode.INPUT_PATH_INVALID,
                severity="error",
                path=".",
                line=None,
                message=message,
            )
        )
        return result

    if preflight_diagnostics:
        result.diagnostics.extend(preflight_diagnostics)
        return result

    try:
        root_mode = root.stat().st_mode
    except (OSError, ValueError) as exc:
        result.diagnostics.append(_input_access_diagnostic(exc))
        return result

    if not stat.S_ISDIR(root_mode):
        result.diagnostics.append(
            ScanDiagnostic(
                code=DiagnosticCode.INPUT_PATH_INVALID,
                severity="error",
                path=".",
                line=None,
                message="input path is not a directory",
            )
        )
        return result

    try:
        gitignore_dirs, gitignore_diagnostic = _load_gitignore_dirs(root)
    except (OSError, ValueError) as exc:
        result.diagnostics.append(_input_access_diagnostic(exc, ".gitignore"))
        return result
    excluded_names.update(gitignore_dirs)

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

        # Prune excluded and symlinked directories in-place so os.walk doesn't
        # descend into them.
        kept_dirnames: list[str] = []
        for dirname in sorted(dirnames):
            candidate = dirpath / dirname
            if dirname in excluded_names or candidate in excluded_abs:
                continue
            try:
                mode = _lstat_mode(candidate)
            except OSError as exc:
                path = _rel(candidate, root)
                result.diagnostics.append(
                    ScanDiagnostic(
                        code=DiagnosticCode.TRAVERSAL_ERROR,
                        severity="error",
                        path=path,
                        line=None,
                        message=f"cannot traverse {path}: {_error_reason(exc)}",
                    )
                )
                continue
            if stat.S_ISLNK(mode):
                result.symlinks_ignored += 1
                continue
            kept_dirnames.append(dirname)
        dirnames[:] = kept_dirnames

        for filename in sorted(filenames):
            filepath = dirpath / filename
            result.files_encountered += 1

            try:
                mode = _lstat_mode(filepath)
            except OSError as exc:
                path = _rel(filepath, root)
                result.diagnostics.append(
                    ScanDiagnostic(
                        code=DiagnosticCode.FILE_UNREADABLE,
                        severity="error",
                        path=path,
                        line=None,
                        message=f"cannot inspect {path}: {_error_reason(exc)}",
                    )
                )
                continue

            # Never follow symlinks
            if stat.S_ISLNK(mode):
                result.symlinks_ignored += 1
                continue

            # os.walk treats entries whose is_dir() probe raised OSError as
            # files. Never silently skip a directory returned in filenames.
            if stat.S_ISDIR(mode):
                path = _rel(filepath, root)
                result.diagnostics.append(
                    ScanDiagnostic(
                        code=DiagnosticCode.TRAVERSAL_ERROR,
                        severity="error",
                        path=path,
                        line=None,
                        message=(
                            f"cannot traverse {path}: "
                            "directory was classified as a file"
                        ),
                    )
                )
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
        result.unsupported_files += 1
        return

    rel = _rel(filepath, root)

    # Guard: file size
    try:
        size = filepath.stat().st_size
    except OSError as exc:
        result.supported_files_skipped += 1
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
        result.supported_files_skipped += 1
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
        result.supported_files_skipped += 1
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
        result.supported_files_skipped += 1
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

    result.supported_files_inspected += 1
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


def _lstat_mode(path: Path) -> int:
    """Return the lstat mode for *path*, raising OSError if it cannot be inspected."""
    return os.lstat(path).st_mode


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
    try:
        st = gitignore.stat()
    except (FileNotFoundError, NotADirectoryError):
        return names, None
    if not stat.S_ISREG(st.st_mode):
        return names, None
    if st.st_size > AUX_FILE_SIZE_LIMIT:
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
    for line in gitignore.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")):
            continue
        line = line.rstrip("/")
        if "/" not in line and "*" not in line:
            names.add(line)
    return names, None

from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path

import pytest

from env_auditor import scanner as sc
from env_auditor.models import DiagnosticCode
from env_auditor.patterns import LanguagePattern
from env_auditor.scanner import (
    AUX_FILE_SIZE_LIMIT,
    FILE_SIZE_LIMIT,
    MAX_LINE_LENGTH,
    scan_directory,
)

# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────


def make_file(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


# ──────────────────────────────────────────────────────────────────────────────
# JavaScript / TypeScript
# ──────────────────────────────────────────────────────────────────────────────


def test_js_dot_notation(tmp_path):
    make_file(tmp_path / "app.js", "const x = process.env.MY_KEY;\n")
    result = scan_directory(tmp_path)
    assert "MY_KEY" in result.all_keys


def test_js_bracket_single_quote(tmp_path):
    make_file(tmp_path / "app.js", "const x = process.env['MY_KEY'];\n")
    result = scan_directory(tmp_path)
    assert "MY_KEY" in result.all_keys


def test_js_bracket_double_quote(tmp_path):
    make_file(tmp_path / "app.js", 'const x = process.env["MY_KEY"];\n')
    result = scan_directory(tmp_path)
    assert "MY_KEY" in result.all_keys


def test_ts_file(tmp_path):
    make_file(tmp_path / "config.ts", "export const key = process.env.TS_KEY;\n")
    result = scan_directory(tmp_path)
    assert "TS_KEY" in result.all_keys


def test_js_dynamic_ref_flagged(tmp_path):
    make_file(tmp_path / "app.js", "const x = process.env[someVar];\n")
    result = scan_directory(tmp_path)
    assert len(result.dynamic_refs) >= 1
    assert "MY_KEY" not in result.all_keys


# ──────────────────────────────────────────────────────────────────────────────
# Python
# ──────────────────────────────────────────────────────────────────────────────


def test_py_environ_bracket(tmp_path):
    make_file(tmp_path / "db.py", "url = os.environ['DB_URL']\n")
    result = scan_directory(tmp_path)
    assert "DB_URL" in result.all_keys


def test_py_environ_get(tmp_path):
    make_file(tmp_path / "db.py", "url = os.environ.get('DB_URL')\n")
    result = scan_directory(tmp_path)
    assert "DB_URL" in result.all_keys


def test_py_getenv(tmp_path):
    make_file(tmp_path / "db.py", 'url = os.getenv("DB_URL")\n')
    result = scan_directory(tmp_path)
    assert "DB_URL" in result.all_keys


def test_py_dynamic_ref_flagged(tmp_path):
    make_file(tmp_path / "loader.py", "val = os.environ[key]\n")
    result = scan_directory(tmp_path)
    assert len(result.dynamic_refs) >= 1


# ──────────────────────────────────────────────────────────────────────────────
# Go
# ──────────────────────────────────────────────────────────────────────────────


def test_go_getenv(tmp_path):
    make_file(tmp_path / "main.go", 'url := os.Getenv("GO_URL")\n')
    result = scan_directory(tmp_path)
    assert "GO_URL" in result.all_keys


def test_go_lookupenv(tmp_path):
    make_file(tmp_path / "main.go", 'val, ok := os.LookupEnv("GO_SECRET")\n')
    result = scan_directory(tmp_path)
    assert "GO_SECRET" in result.all_keys


# ──────────────────────────────────────────────────────────────────────────────
# Ruby
# ──────────────────────────────────────────────────────────────────────────────


def test_ruby_env_bracket(tmp_path):
    make_file(tmp_path / "app.rb", "key = ENV['RUBY_KEY']\n")
    result = scan_directory(tmp_path)
    assert "RUBY_KEY" in result.all_keys


def test_ruby_env_fetch(tmp_path):
    make_file(tmp_path / "app.rb", "key = ENV.fetch('RUBY_SECRET')\n")
    result = scan_directory(tmp_path)
    assert "RUBY_SECRET" in result.all_keys


# ──────────────────────────────────────────────────────────────────────────────
# Shell
# ──────────────────────────────────────────────────────────────────────────────


def test_shell_brace_syntax(tmp_path):
    make_file(tmp_path / "deploy.sh", "echo ${MY_SECRET}\n")
    result = scan_directory(tmp_path)
    assert "MY_SECRET" in result.all_keys


def test_shell_dollar_syntax(tmp_path):
    make_file(tmp_path / "deploy.sh", "export VALUE=$MY_KEY\n")
    result = scan_directory(tmp_path)
    assert "MY_KEY" in result.all_keys


# ──────────────────────────────────────────────────────────────────────────────
# Docker
# ──────────────────────────────────────────────────────────────────────────────


def test_dockerfile_env(tmp_path):
    make_file(tmp_path / "Dockerfile", "ENV DOCKER_VAR=default\n")
    result = scan_directory(tmp_path)
    assert "DOCKER_VAR" in result.all_keys


def test_dockerfile_arg(tmp_path):
    make_file(tmp_path / "Dockerfile", "ARG BUILD_SECRET\n")
    result = scan_directory(tmp_path)
    assert "BUILD_SECRET" in result.all_keys


def test_dockerfile_env_multiple_vars_one_line(tmp_path):
    """Docker's recommended style: ENV KEY1=a KEY2=b KEY3=c on a single line
    (reduces image layers). All three keys must be captured, not just the
    first one immediately after the ENV keyword."""
    make_file(
        tmp_path / "Dockerfile",
        "ENV KEY1=val1 KEY2=val2 KEY3=val3\n",
    )
    result = scan_directory(tmp_path)
    assert {"KEY1", "KEY2", "KEY3"} <= result.all_keys


def test_dockerfile_run_line_not_falsely_flagged(tmp_path):
    """RUN lines commonly set shell-local variables scoped to that single
    command (e.g. DEBIAN_FRONTEND for apt-get). These are not container ENV
    declarations and must not be reported as application env vars."""
    make_file(
        tmp_path / "Dockerfile",
        "RUN DEBIAN_FRONTEND=noninteractive apt-get install -y curl\n"
        "RUN NODE_ENV=production npm run build\n",
    )
    result = scan_directory(tmp_path)
    assert "DEBIAN_FRONTEND" not in result.all_keys
    assert "NODE_ENV" not in result.all_keys


def test_dockerfile_label_line_not_falsely_flagged(tmp_path):
    """LABEL sets image metadata, not environment variables."""
    make_file(
        tmp_path / "Dockerfile",
        "LABEL VERSION=1.0.3 MAINTAINER=me\n",
    )
    result = scan_directory(tmp_path)
    assert "VERSION" not in result.all_keys
    assert "MAINTAINER" not in result.all_keys


def test_extensionless_non_dockerfile_not_scanned_with_docker_patterns(tmp_path):
    """Regression test: Docker's LanguagePattern previously registered
    extensions=[""] into EXTENSION_MAP, which meant every extensionless
    file (Makefile, LICENSE, README, ...), not just genuine Dockerfiles,
    fell through to Docker's ENV/ARG detection via the generic extension
    lookup. A Makefile line that happens to start with ENV/ARG followed by
    an uppercase identifier must not be reported as an application env var."""
    make_file(
        tmp_path / "Makefile",
        "ENV DEPLOY_TARGET=production\nARG RELEASE_VERSION=1.0\n",
    )
    result = scan_directory(tmp_path)
    assert "DEPLOY_TARGET" not in result.all_keys
    assert "RELEASE_VERSION" not in result.all_keys


# ──────────────────────────────────────────────────────────────────────────────
# Exclusion behavior
# ──────────────────────────────────────────────────────────────────────────────


def test_node_modules_excluded(tmp_path):
    make_file(tmp_path / "node_modules" / "lib.js", "process.env.HIDDEN_KEY\n")
    make_file(tmp_path / "app.js", "process.env.VISIBLE_KEY\n")
    result = scan_directory(tmp_path)
    assert "VISIBLE_KEY" in result.all_keys
    assert "HIDDEN_KEY" not in result.all_keys
    assert result.diagnostics == []


def test_git_dir_excluded(tmp_path):
    make_file(tmp_path / ".git" / "hook.sh", "echo ${GIT_SECRET}\n")
    result = scan_directory(tmp_path)
    assert "GIT_SECRET" not in result.all_keys


def test_gitignore_simple_dirs_excluded(tmp_path):
    make_file(
        tmp_path / ".gitignore",
        "# comment\n\n!keep\nignored_dir/\ndocs/guide\n*.log\n",
    )
    make_file(tmp_path / "ignored_dir" / "app.py", 'os.environ["IGNORED_DIR_KEY"]\n')
    make_file(
        tmp_path / "docs" / "guide" / "app.py", 'os.environ["NESTED_GUIDE_KEY"]\n'
    )
    make_file(tmp_path / "app.py", 'os.environ["VISIBLE_KEY"]\n')

    result = scan_directory(tmp_path)

    assert result.all_keys == frozenset({"VISIBLE_KEY", "NESTED_GUIDE_KEY"})


def test_oversized_gitignore_records_diagnostic(tmp_path, capsys):
    (tmp_path / ".gitignore").write_bytes(b"x" * (AUX_FILE_SIZE_LIMIT + 1))
    make_file(tmp_path / "ignored_dir" / "app.py", 'os.environ["IGNORED_KEY"]\n')

    result = scan_directory(tmp_path)

    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.GITIGNORE_TOO_LARGE
    )
    assert diagnostic.severity == "warning"
    assert diagnostic.path == ".gitignore"
    assert diagnostic.line is None
    assert "IGNORED_KEY" in result.all_keys
    assert capsys.readouterr().err == ""


def test_extra_exclude_dir(tmp_path):
    make_file(tmp_path / "vendor" / "lib.py", 'os.environ["VENDOR_KEY"]\n')
    make_file(tmp_path / "src" / "app.py", 'os.environ["APP_KEY"]\n')
    extra = [tmp_path / "vendor"]
    result = scan_directory(tmp_path, extra_exclude=extra)
    assert "APP_KEY" in result.all_keys
    assert "VENDOR_KEY" not in result.all_keys


def test_extra_exclude_matches_path_not_basename(tmp_path):
    """Excluding one directory must not exclude every other directory that
    happens to share the same basename elsewhere in the tree. Regression
    test: --exclude src/vendor previously also excluded root-level vendor/
    because exclusion matched on directory name alone, not full path."""
    make_file(tmp_path / "vendor" / "lib.py", 'os.environ["ROOT_VENDOR_KEY"]\n')
    make_file(
        tmp_path / "src" / "vendor" / "other.py", 'os.environ["SRC_VENDOR_KEY"]\n'
    )
    extra = [tmp_path / "src" / "vendor"]
    result = scan_directory(tmp_path, extra_exclude=extra)
    assert "ROOT_VENDOR_KEY" in result.all_keys, (
        "root-level vendor/ was wrongly excluded due to basename-only matching"
    )
    assert "SRC_VENDOR_KEY" not in result.all_keys
    assert result.diagnostics == []


def test_excluded_dir_with_oversized_file_is_not_a_diagnostic(tmp_path):
    big = tmp_path / "vendor" / "big.py"
    big.parent.mkdir()
    big.write_bytes(b"x" * (FILE_SIZE_LIMIT + 1))

    result = scan_directory(tmp_path, extra_exclude=[tmp_path / "vendor"])

    assert result.diagnostics == []
    assert result.skipped_files == []


# ──────────────────────────────────────────────────────────────────────────────
# Large file skip
# ──────────────────────────────────────────────────────────────────────────────


def test_large_file_skipped(tmp_path):
    big = tmp_path / "big.py"
    big.write_bytes(b"os.environ['HUGE_KEY']\n" + b"x" * (FILE_SIZE_LIMIT + 1))
    result = scan_directory(tmp_path)
    assert "HUGE_KEY" not in result.all_keys
    assert len(result.skipped_files) >= 1
    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.FILE_TOO_LARGE
    )
    assert diagnostic.severity == "error"
    assert diagnostic.path == "big.py"
    assert diagnostic.line is None


def test_unsupported_extension_is_not_a_diagnostic(tmp_path):
    make_file(tmp_path / "app.py", 'os.environ["VISIBLE_KEY"]\n')
    make_file(tmp_path / "notes.xyz", 'os.environ["IGNORED_KEY"]\n')

    result = scan_directory(tmp_path)

    assert result.diagnostics == []
    assert result.skipped_files == []
    assert result.files_encountered == 2
    assert result.supported_files_inspected == 1
    assert result.supported_files_skipped == 0
    assert result.symlinks_ignored == 0
    assert result.unsupported_files == 1


def test_scan_counts_distinguish_supported_and_skipped_files(tmp_path):
    make_file(tmp_path / "app.py", 'os.environ["VISIBLE_KEY"]\n')
    big = tmp_path / "big.py"
    big.write_bytes(b"x" * (FILE_SIZE_LIMIT + 1))
    make_file(tmp_path / "notes.xyz", 'os.environ["IGNORED_KEY"]\n')

    result = scan_directory(tmp_path)

    assert result.files_encountered == 3
    assert result.supported_files_inspected == 1
    assert result.supported_files_skipped == 1
    assert result.symlinks_ignored == 0
    assert result.unsupported_files == 1
    assert result.files_encountered == (
        result.supported_files_inspected
        + result.supported_files_skipped
        + result.symlinks_ignored
        + result.unsupported_files
    )


def test_symlink_file_and_dir_are_counted_as_ignored(tmp_path):
    real = tmp_path / "real.py"
    real.write_text('os.environ["REAL_KEY"]\n', encoding="utf-8")
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "secret.py").write_text(
        'os.environ["SYMLINK_SECRET"]\n', encoding="utf-8"
    )
    link = tmp_path / "link.py"
    link_dir = tmp_path / "linked_dir"
    try:
        link.symlink_to(real)
        link_dir.symlink_to(real_dir)
    except OSError:
        pytest.skip("symlinks not supported on this platform")

    result = scan_directory(tmp_path)

    assert result.files_encountered == 3
    assert result.supported_files_inspected == 2
    assert result.supported_files_skipped == 0
    assert result.symlinks_ignored == 2
    assert result.unsupported_files == 0
    assert result.diagnostics == []


def test_nonexistent_scan_root_records_input_diagnostic(tmp_path):
    missing = tmp_path / "missing"
    result = scan_directory(missing)

    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.INPUT_PATH_INVALID
    )
    assert diagnostic.severity == "error"
    assert diagnostic.path == "."
    assert diagnostic.line is None
    assert "cannot access input path" in diagnostic.message
    assert str(tmp_path) not in diagnostic.message
    assert result.files_encountered == 0
    assert result.supported_files_inspected == 0


def test_file_scan_root_records_input_diagnostic(tmp_path):
    not_dir = make_file(tmp_path / "app.py", 'os.environ["VISIBLE_KEY"]\n')

    result = scan_directory(not_dir)

    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.INPUT_PATH_INVALID
    )
    assert diagnostic.severity == "error"
    assert diagnostic.path == "."
    assert diagnostic.line is None
    assert diagnostic.message == "input path is not a directory"
    assert result.all_keys == frozenset()


def test_inaccessible_scan_root_records_input_diagnostic(tmp_path, monkeypatch):
    root = tmp_path / "blocked"
    root.mkdir()

    original_stat = Path.stat

    def deny_root(self, *args, **kwargs):
        if self == root:
            raise PermissionError(13, "Permission denied", str(root))
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", deny_root)
    result = scan_directory(root)

    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.INPUT_PATH_INVALID
    )
    assert diagnostic.severity == "error"
    assert diagnostic.path == "."
    assert "cannot access input path" in diagnostic.message
    assert "Permission denied" in diagnostic.message
    assert str(tmp_path) not in diagnostic.message


def test_oversized_unsupported_file_is_not_a_diagnostic(tmp_path):
    big = tmp_path / "image.png"
    big.write_bytes(b"x" * (FILE_SIZE_LIMIT + 1))

    result = scan_directory(tmp_path)

    assert result.diagnostics == []
    assert result.skipped_files == []


def test_overlong_line_records_diagnostic(tmp_path):
    make_file(tmp_path / "app.py", "x" * (MAX_LINE_LENGTH + 1) + "\n")
    result = scan_directory(tmp_path)
    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.LINE_TOO_LONG
    )
    assert diagnostic.severity == "error"
    assert diagnostic.path == "app.py"
    assert diagnostic.line == 1


# ──────────────────────────────────────────────────────────────────────────────
# Symlink handling
# ──────────────────────────────────────────────────────────────────────────────


def test_symlink_file_skipped(tmp_path):
    real = tmp_path / "real.py"
    real.write_text('os.environ["REAL_KEY"]\n', encoding="utf-8")
    link = tmp_path / "link.py"
    try:
        link.symlink_to(real)
    except OSError:
        pytest.skip("symlinks not supported on this platform")

    result = scan_directory(tmp_path)
    # real.py itself should be found, but not via the symlink
    # The key may or may not appear (real.py is scanned) — test that symlink is not followed
    # by checking that the symlink itself is not double-counted
    occurrences = result.references.get("REAL_KEY", [])
    files = [o.file for o in occurrences]
    # 'link.py' should not appear
    assert not any("link.py" in f for f in files)
    assert result.diagnostics == []


def test_symlink_dir_skipped(tmp_path):
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "secret.py").write_text(
        'os.environ["SYMLINK_SECRET"]\n', encoding="utf-8"
    )
    link_dir = tmp_path / "linked_dir"
    try:
        link_dir.symlink_to(real_dir)
    except OSError:
        pytest.skip("symlinks not supported on this platform")

    result = scan_directory(tmp_path)
    # Should find via real_dir but not via linked_dir (followlinks=False)
    files = [o.file for o in result.references.get("SYMLINK_SECRET", [])]
    assert not any("linked_dir" in f for f in files)
    assert result.diagnostics == []


# ──────────────────────────────────────────────────────────────────────────────
# Unreadable file
# ──────────────────────────────────────────────────────────────────────────────


def test_unreadable_file_handled_gracefully(tmp_path):
    if sys.platform == "win32":
        pytest.skip("chmod file locking not reliable on Windows")
    if hasattr(os, "getuid") and os.getuid() == 0:
        pytest.skip("chmod restrictions do not apply to root")
    p = tmp_path / "locked.py"
    p.write_text('os.environ["LOCKED_KEY"]\n', encoding="utf-8")
    p.chmod(0o000)
    try:
        result = scan_directory(tmp_path)
        assert "LOCKED_KEY" not in result.all_keys
        assert "locked.py" in result.skipped_files
        diagnostic = next(
            d for d in result.diagnostics if d.code is DiagnosticCode.FILE_UNREADABLE
        )
        assert diagnostic.severity == "error"
        assert diagnostic.path == "locked.py"
    finally:
        p.chmod(0o644)


# ──────────────────────────────────────────────────────────────────────────────
# Lowercase names not matched
# ──────────────────────────────────────────────────────────────────────────────


def test_lowercase_names_ignored(tmp_path):
    make_file(tmp_path / "app.py", 'os.environ["lowercase_key"]\n')
    result = scan_directory(tmp_path)
    assert "lowercase_key" not in result.all_keys


# ──────────────────────────────────────────────────────────────────────────────
# Integration: sample project fixture
# ──────────────────────────────────────────────────────────────────────────────


def test_sample_project(tmp_path):
    """Integration test using the sample_project fixture."""
    fixture = Path(__file__).parent / "fixtures" / "sample_project"
    if not fixture.exists():
        pytest.skip("sample_project fixture not found")

    result = scan_directory(fixture)
    assert "DATABASE_URL" in result.all_keys
    assert "STRIPE_WEBHOOK_SECRET" in result.all_keys
    assert "REDIS_URL" in result.all_keys
    assert "API_KEY" in result.all_keys
    assert "JWT_SECRET" in result.all_keys
    assert len(result.dynamic_refs) >= 1


# ──────────────────────────────────────────────────────────────────────────────
# Coverage: error path stubs (no chmod required)
# ──────────────────────────────────────────────────────────────────────────────


def test_nonexistent_file_stat_skipped(tmp_path, monkeypatch):
    """Files that disappear between walk and stat are reported, not fatal."""
    vanish = make_file(tmp_path / "vanish.py", 'os.environ["VANISH_KEY"]\n')
    make_file(tmp_path / "keep.py", 'os.environ["KEEP_KEY"]\n')

    original_stat = Path.stat

    def fake_stat(self, *args, **kwargs):
        if self == vanish:
            raise OSError("no such file")
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fake_stat)
    result = scan_directory(tmp_path)

    assert isinstance(result, sc.ScanResult)
    assert "VANISH_KEY" not in result.all_keys
    assert "KEEP_KEY" in result.all_keys
    assert "vanish.py" in result.skipped_files
    diagnostic = next(
        d
        for d in result.diagnostics
        if d.code is DiagnosticCode.FILE_UNREADABLE and d.path == "vanish.py"
    )
    assert diagnostic.severity == "error"
    assert diagnostic.line is None
    assert "cannot stat vanish.py" in diagnostic.message
    assert "no such file" in diagnostic.message
    assert str(tmp_path) not in diagnostic.message


def test_scan_file_unicode_error_handled(tmp_path, monkeypatch):
    """Decoding failures are skipped and recorded as invalid encoding."""
    p = tmp_path / "bad.py"
    p.write_text('os.environ["GOOD_KEY"]\n', encoding="utf-8")

    result = sc.ScanResult()

    original_read_text = Path.read_text

    def raise_unicode(self, *args, **kwargs):
        if self == p:
            raise UnicodeDecodeError("utf-8", b"", 0, 1, "bad")
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", raise_unicode)
    sc._scan_file(p, tmp_path, result)

    assert "GOOD_KEY" not in result.references
    rel = str(p.relative_to(tmp_path))
    assert rel in result.skipped_files
    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.FILE_INVALID_ENCODING
    )
    assert diagnostic.severity == "error"
    assert diagnostic.path == "bad.py"
    assert diagnostic.line is None
    assert "UTF-8" in diagnostic.message
    assert "bad" in diagnostic.message


def test_invalid_encoding_records_diagnostic(tmp_path):
    (tmp_path / "bad.py").write_bytes(b'os.environ["GOOD_KEY"]\n\xff\xfe\n')

    result = scan_directory(tmp_path)

    assert "GOOD_KEY" not in result.all_keys
    assert "bad.py" in result.skipped_files
    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.FILE_INVALID_ENCODING
    )
    assert diagnostic.severity == "error"
    assert diagnostic.path == "bad.py"
    assert diagnostic.line is None
    assert "cannot decode bad.py as UTF-8" in diagnostic.message
    assert str(tmp_path) not in diagnostic.message


def test_walk_error_records_diagnostic(tmp_path, monkeypatch):
    def fake_walk(root, followlinks=False, onerror=None):
        if onerror is not None:
            onerror(OSError(13, "Permission denied", str(tmp_path / "blocked")))
        return iter(())

    monkeypatch.setattr(sc.os, "walk", fake_walk)
    result = scan_directory(tmp_path)

    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.TRAVERSAL_ERROR
    )
    assert diagnostic.severity == "error"
    assert diagnostic.path == "blocked"
    assert diagnostic.line is None
    assert "cannot traverse blocked" in diagnostic.message
    assert "Permission denied" in diagnostic.message
    assert str(tmp_path) not in diagnostic.message


def test_walk_error_without_filename_uses_scan_root(tmp_path, monkeypatch):
    def fake_walk(root, followlinks=False, onerror=None):
        if onerror is not None:
            onerror(OSError("walk failed"))
        return iter(())

    monkeypatch.setattr(sc.os, "walk", fake_walk)
    result = scan_directory(tmp_path)

    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.TRAVERSAL_ERROR
    )
    assert diagnostic.path == "."
    assert "cannot traverse ." in diagnostic.message
    assert "walk failed" in diagnostic.message


# ──────────────────────────────────────────────────────────────────────────────
# ReDoS protection
# ──────────────────────────────────────────────────────────────────────────────


def test_very_long_line_skipped(tmp_path):
    """Lines over 2000 chars are skipped to prevent ReDoS."""
    long_line = "x" * 2001
    make_file(tmp_path / "app.py", f'{long_line}\nos.environ["NORMAL_KEY"]\n')
    result = scan_directory(tmp_path)
    # NORMAL_KEY on a normal line should still be found
    assert "NORMAL_KEY" in result.all_keys


# ──────────────────────────────────────────────────────────────────────────────
# Coverage: deterministic symlink, validation, and path helpers
# ──────────────────────────────────────────────────────────────────────────────


def test_symlink_branches_skip_dir_and_file_without_os_symlinks(tmp_path, monkeypatch):
    make_file(tmp_path / "linked_dir" / "secret.py", 'os.environ["LINKED_DIR"]\n')
    make_file(tmp_path / "link.py", 'os.environ["LINKED_FILE"]\n')
    make_file(tmp_path / "visible.py", 'os.environ["VISIBLE_KEY"]\n')
    original_lstat_mode = sc._lstat_mode

    def fake_lstat_mode(path):
        if path.name in {"linked_dir", "link.py"}:
            return stat.S_IFLNK
        return original_lstat_mode(path)

    monkeypatch.setattr(sc, "_lstat_mode", fake_lstat_mode)
    result = scan_directory(tmp_path)

    assert result.symlinks_ignored == 2
    assert "VISIBLE_KEY" in result.all_keys
    assert "LINKED_DIR" not in result.all_keys
    assert "LINKED_FILE" not in result.all_keys


def test_static_pattern_invalid_var_key_is_skipped(tmp_path, monkeypatch):
    pattern = LanguagePattern(
        name="Test",
        extensions=[".py"],
        static_patterns=[re.compile(r"KEY=([^ ]+)")],
    )
    monkeypatch.setitem(sc.EXTENSION_MAP, ".py", [pattern])
    make_file(tmp_path / "app.py", "KEY=bad-key KEY=GOOD_KEY\n")

    result = scan_directory(tmp_path)

    assert "GOOD_KEY" in result.all_keys
    assert "bad-key" not in result.all_keys


def test_shell_noise_keys_are_skipped(tmp_path):
    make_file(tmp_path / "deploy.sh", "echo $PATH ${HOME} $APP_KEY\n")

    result = scan_directory(tmp_path)

    assert "APP_KEY" in result.all_keys
    assert "PATH" not in result.all_keys
    assert "HOME" not in result.all_keys


def test_occurrences_are_capped_per_key(tmp_path):
    lines = 'os.environ["REPEAT_KEY"]\n' * (sc.MAX_OCCURRENCES_PER_KEY + 1)
    make_file(tmp_path / "app.py", lines)

    result = scan_directory(tmp_path)

    assert len(result.references["REPEAT_KEY"]) == sc.MAX_OCCURRENCES_PER_KEY


def test_rel_outside_root_returns_absolute_path(tmp_path):
    outside = tmp_path.parent / "outside.py"
    assert sc._rel(outside, tmp_path) == str(outside)


def test_lstat_failure_on_file_entry_records_diagnostic(tmp_path, monkeypatch):
    locked = make_file(tmp_path / "locked.py", 'os.environ["LOCKED_KEY"]\n')
    original_lstat = sc.os.lstat

    def fail_lstat(path, *args, **kwargs):
        if Path(path) == locked:
            raise PermissionError(13, "Permission denied", str(path))
        return original_lstat(path, *args, **kwargs)

    monkeypatch.setattr(sc.os, "lstat", fail_lstat)
    result = scan_directory(tmp_path)

    assert "LOCKED_KEY" not in result.all_keys
    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.FILE_UNREADABLE
    )
    assert diagnostic.severity == "error"
    assert diagnostic.path == "locked.py"
    assert "cannot inspect locked.py" in diagnostic.message
    assert "Permission denied" in diagnostic.message


def test_lstat_failure_on_directory_entry_records_diagnostic(tmp_path, monkeypatch):
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    make_file(blocked / "hidden.py", 'os.environ["HIDDEN_KEY"]\n')
    original_lstat = sc.os.lstat

    def fail_lstat(path, *args, **kwargs):
        if Path(path) == blocked:
            raise PermissionError(13, "Permission denied", str(path))
        return original_lstat(path, *args, **kwargs)

    monkeypatch.setattr(sc.os, "lstat", fail_lstat)
    result = scan_directory(tmp_path)

    assert "HIDDEN_KEY" not in result.all_keys
    diagnostic = next(
        d for d in result.diagnostics if d.code is DiagnosticCode.TRAVERSAL_ERROR
    )
    assert diagnostic.severity == "error"
    assert diagnostic.path == "blocked"
    assert "cannot traverse blocked" in diagnostic.message
    assert "Permission denied" in diagnostic.message


def test_gitignore_directory_is_ignored(tmp_path):
    (tmp_path / ".gitignore").mkdir()
    make_file(tmp_path / "app.py", 'os.environ["VISIBLE_KEY"]\n')

    result = scan_directory(tmp_path)

    assert result.diagnostics == []
    assert "VISIBLE_KEY" in result.all_keys

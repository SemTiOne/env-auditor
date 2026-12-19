from __future__ import annotations

import builtins
import json
import os
from pathlib import Path

import pytest

from env_auditor import cli
from env_auditor import config as config_module
from env_auditor import scanner as sc
from env_auditor.cli import (
    _build_config,
    _build_parser,
    _preflight_diagnostic,
    _project_path,
    _resolve_exclude_dirs,
    main,
)
from env_auditor.config import CONFIG_FILE_SIZE_LIMIT
from env_auditor.scanner import AUX_FILE_SIZE_LIMIT, FILE_SIZE_LIMIT, MAX_LINE_LENGTH


def run_cli(
    args: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, str, str]:
    with pytest.raises(SystemExit) as exc:
        main(args)
    captured = capsys.readouterr()
    return int(exc.value.code), captured.out, captured.err


def write_project(tmp_path: Path, code: str, env: str) -> Path:
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    env_path = tmp_path / ".env.example"
    env_path.write_text(env, encoding="utf-8")
    return env_path


def scan_args(tmp_path: Path, env_path: Path, *extra: str) -> list[str]:
    return [str(tmp_path), "--env", str(env_path), "--no-color", *extra]


def deny_file_reads(monkeypatch, target: Path) -> None:
    """Simulate a read permission error for *target* across TOML loaders."""
    original_open = builtins.open
    original_read_text = Path.read_text

    def deny_open(file, *args, **kwargs):
        try:
            candidate = Path(file)
        except TypeError:
            candidate = None
        if candidate == target:
            raise PermissionError(13, "Permission denied", str(target))
        return original_open(file, *args, **kwargs)

    def deny_read_text(self, *args, **kwargs):
        if self == target:
            raise PermissionError(13, "Permission denied", str(target))
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", deny_open)
    monkeypatch.setattr(Path, "read_text", deny_read_text)


def deny_path_access(monkeypatch, target: Path) -> None:
    """Model pathlib permission semantics for *target*.

    ``Path.stat()`` raises ``PermissionError``, while ``Path.exists()`` and
    ``Path.is_file()`` swallow the error and return ``False``.
    """
    original_stat = Path.stat
    original_exists = Path.exists
    original_is_file = Path.is_file

    def deny_stat(self, *args, **kwargs):
        if self == target:
            raise PermissionError(13, "Permission denied", str(self))
        return original_stat(self, *args, **kwargs)

    def deny_exists(self, *args, **kwargs):
        if self == target:
            return False
        return original_exists(self, *args, **kwargs)

    def deny_is_file(self, *args, **kwargs):
        if self == target:
            return False
        return original_is_file(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", deny_stat)
    monkeypatch.setattr(Path, "exists", deny_exists)
    monkeypatch.setattr(Path, "is_file", deny_is_file)


class _MisclassifiedDirEntry:
    """DirEntry proxy whose directory probe fails like os.walk's is_dir()."""

    def __init__(self, entry) -> None:
        self._entry = entry

    def is_dir(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied", self._entry.path)

    def __getattr__(self, name):
        return getattr(self._entry, name)


class _ScandirProxy:
    """scandir proxy that makes one entry's is_dir() probe fail."""

    def __init__(self, entries, fail_name: str) -> None:
        self._entries = entries
        self._fail_name = fail_name

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._entries.close()

    def __iter__(self):
        return self

    def __next__(self):
        entry = next(self._entries)
        if entry.name == self._fail_name:
            return _MisclassifiedDirEntry(entry)
        return entry

    def close(self) -> None:
        self._entries.close()


def fail_entry_is_dir(monkeypatch, name: str) -> None:
    """Make os.walk see a failing DirEntry.is_dir() for *name*."""
    original_scandir = os.scandir

    def fake_scandir(path="."):
        return _ScandirProxy(original_scandir(path), name)

    monkeypatch.setattr(os, "scandir", fake_scandir)


def deny_lstat(monkeypatch, target: Path) -> None:
    """Simulate an lstat permission error for *target* in the scanner."""
    original_lstat = os.lstat

    def fail_lstat(path, *args, **kwargs):
        try:
            candidate = Path(path)
        except TypeError:
            candidate = None
        if candidate == target:
            raise PermissionError(13, "Permission denied", str(path))
        return original_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", fail_lstat)


def test_oversized_supported_file_makes_scan_incomplete(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    (tmp_path / "big.py").write_bytes(b"x" * (FILE_SIZE_LIMIT + 1))

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(d for d in data["diagnostics"] if d["code"] == "FILE_TOO_LARGE")
    assert diagnostic["path"] == "big.py"
    assert diagnostic["line"] is None
    assert diagnostic["severity"] == "error"


def test_overlong_line_makes_scan_incomplete(tmp_path, capsys):
    prefix = 'os.environ["HIDDEN"]'
    long_line = prefix + "#" + "x" * (MAX_LINE_LENGTH + 1 - len(prefix) - 1)
    assert len(long_line) == MAX_LINE_LENGTH + 1
    env_path = write_project(
        tmp_path,
        'os.environ["VISIBLE"]\n' + long_line + "\n",
        "VISIBLE=1\nHIDDEN=2\n",
    )

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    diagnostic = next(d for d in data["diagnostics"] if d["code"] == "LINE_TOO_LONG")
    assert diagnostic["path"] == "app.py"
    assert diagnostic["line"] == 2


def test_line_at_exact_limit_is_scanned(tmp_path, capsys):
    prefix = 'os.environ["AT_LIMIT"]'
    line = prefix + "#" + "x" * (MAX_LINE_LENGTH - len(prefix) - 1)
    assert len(line) == MAX_LINE_LENGTH
    env_path = write_project(tmp_path, line + "\n", "AT_LIMIT=1\n")

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 0
    assert data["status"] == "pass"
    assert data["diagnostics"] == []


def test_incomplete_scan_never_prints_pass(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    (tmp_path / "big.py").write_bytes(b"x" * (FILE_SIZE_LIMIT + 1))

    code, out, _ = run_cli(scan_args(tmp_path, env_path), capsys)

    assert code == 2
    assert "PASS" not in out
    assert "incomplete" in out.lower()
    assert "big.py" in out


def test_unreadable_file_makes_scan_incomplete(tmp_path, capsys, monkeypatch):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    locked = tmp_path / "locked.py"
    locked.write_text('os.environ["LOCKED_KEY"]\n', encoding="utf-8")

    original_read_text = Path.read_text

    def raise_oserror(self, *args, **kwargs):
        if self == locked:
            raise OSError("access denied")
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", raise_oserror)

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    diagnostic = next(d for d in data["diagnostics"] if d["code"] == "FILE_UNREADABLE")
    assert diagnostic["path"] == "locked.py"
    assert diagnostic["severity"] == "error"
    assert "cannot read locked.py" in err


def test_stat_failure_makes_scan_incomplete(tmp_path, capsys, monkeypatch):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    vanished = tmp_path / "vanished.py"
    vanished.write_text('os.environ["VANISHED_KEY"]\n', encoding="utf-8")

    original_stat = Path.stat

    def fail_for_vanished(self, *args, **kwargs):
        if self == vanished:
            raise OSError("no such file")
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fail_for_vanished)

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    diagnostic = next(d for d in data["diagnostics"] if d["code"] == "FILE_UNREADABLE")
    assert diagnostic["path"] == "vanished.py"
    assert diagnostic["line"] is None
    assert "cannot stat vanished.py" in err


def test_traversal_error_makes_scan_incomplete(tmp_path, capsys, monkeypatch):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")

    def fake_walk(root, followlinks=False, onerror=None):
        if onerror is not None:
            onerror(OSError(13, "Permission denied", str(tmp_path / "locked_dir")))
        return iter(())

    monkeypatch.setattr(sc.os, "walk", fake_walk)

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    diagnostic = next(d for d in data["diagnostics"] if d["code"] == "TRAVERSAL_ERROR")
    assert diagnostic["path"] == "locked_dir"
    assert diagnostic["severity"] == "error"
    assert "cannot traverse locked_dir" in err
    assert str(tmp_path) not in diagnostic["message"]


def test_invalid_encoding_makes_scan_incomplete(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    (tmp_path / "bad.py").write_bytes(b'os.environ["HIDDEN"]\n\xff\n')

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "FILE_INVALID_ENCODING"
    )
    assert diagnostic["path"] == "bad.py"
    assert diagnostic["line"] is None
    assert "cannot decode bad.py" in err


def test_incomplete_with_policy_findings_shows_both(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["MISSING"]\n', "OTHER=1\n")
    (tmp_path / "big.py").write_bytes(b"x" * (FILE_SIZE_LIMIT + 1))

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)
    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["result"] == "fail"
    assert [item["key"] for item in data["undocumented"]] == ["MISSING"]
    assert any(d["code"] == "FILE_TOO_LARGE" for d in data["diagnostics"])

    text_code, text_out, _ = run_cli(scan_args(tmp_path, env_path), capsys)
    assert text_code == 2
    assert "Result: INCOMPLETE" in text_out
    assert "MISSING" in text_out
    assert "big.py" in text_out


def test_oversized_gitignore_warning_remains_complete(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    (tmp_path / ".gitignore").write_bytes(b"x" * (AUX_FILE_SIZE_LIMIT + 1))

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 0
    assert data["status"] == "pass"
    assert data["result"] == "pass"
    assert data["exit_code"] == 0
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "GITIGNORE_TOO_LARGE"
    )
    assert diagnostic["severity"] == "warning"


def test_unsupported_extension_is_not_a_diagnostic(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    (tmp_path / "notes.xyz").write_text('os.environ["IGNORED"]\n', encoding="utf-8")

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 0
    assert data["status"] == "pass"
    assert data["diagnostics"] == []


def test_symlinked_file_is_an_intentional_exclusion(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    link = tmp_path / "link.py"
    try:
        link.symlink_to(tmp_path / "app.py")
    except OSError:
        pytest.skip("symlinks not supported on this platform")

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 0
    assert data["status"] == "pass"
    assert data["diagnostics"] == []


def test_dynamic_reference_is_reported_without_failing(tmp_path, capsys):
    env_path = write_project(tmp_path, "os.environ[some_key]\n", "VISIBLE=1\n")

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 0
    assert data["status"] == "pass"
    assert data["undocumented"] == []
    assert data["dynamic_refs"][0]["raw"] == "os.environ[some_key]"


def test_missing_scan_root_makes_scan_incomplete_with_structured_diagnostic(
    tmp_path, capsys
):
    missing = tmp_path / "missing"

    code, out, err = run_cli([str(missing), "--format", "json"], capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == "."
    assert diagnostic["line"] is None
    assert "cannot access input path" in diagnostic["message"]
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err


def test_file_as_scan_root_makes_scan_incomplete_with_structured_diagnostic(
    tmp_path, capsys
):
    not_dir = tmp_path / "not_a_dir.py"
    not_dir.write_text('os.environ["VISIBLE"]\n', encoding="utf-8")

    code, out, err = run_cli([str(not_dir), "--format", "json"], capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["path"] == "."
    assert diagnostic["message"] == "input path is not a directory"
    assert "env-auditor: error:" in err


def test_misclassified_directory_makes_scan_incomplete(tmp_path, capsys, monkeypatch):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    restricted = tmp_path / "restricted"
    restricted.mkdir()
    (restricted / "hidden.py").write_text(
        'os.environ["HIDDEN_KEY"]\n', encoding="utf-8"
    )
    fail_entry_is_dir(monkeypatch, "restricted")

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(d for d in data["diagnostics"] if d["code"] == "TRAVERSAL_ERROR")
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == "restricted"
    assert diagnostic["line"] is None
    assert "cannot traverse restricted" in diagnostic["message"]
    assert str(tmp_path) not in diagnostic["message"]
    assert "HIDDEN_KEY" not in out
    assert "PASS" not in out


def test_file_lstat_failure_makes_scan_incomplete(tmp_path, capsys, monkeypatch):
    env_path = write_project(
        tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\nLOCKED=1\n"
    )
    locked = tmp_path / "locked.py"
    locked.write_text('os.environ["LOCKED"]\n', encoding="utf-8")
    deny_lstat(monkeypatch, locked)

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(d for d in data["diagnostics"] if d["code"] == "FILE_UNREADABLE")
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == "locked.py"
    assert diagnostic["line"] is None
    assert "cannot inspect locked.py" in diagnostic["message"]
    assert "Permission denied" in diagnostic["message"]
    assert str(tmp_path) not in diagnostic["message"]
    assert "PASS" not in out


def test_directory_lstat_failure_is_not_traversed_and_incomplete(
    tmp_path, capsys, monkeypatch
):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    linked = tmp_path / "linked_dir"
    linked.mkdir()
    (linked / "hidden.py").write_text('os.environ["HIDDEN_KEY"]\n', encoding="utf-8")
    deny_lstat(monkeypatch, linked)

    code, out, _ = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(d for d in data["diagnostics"] if d["code"] == "TRAVERSAL_ERROR")
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == "linked_dir"
    assert diagnostic["line"] is None
    assert "cannot traverse linked_dir" in diagnostic["message"]
    assert "Permission denied" in diagnostic["message"]
    assert data["undocumented"] == []
    assert "HIDDEN_KEY" not in out
    assert "PASS" not in out


@pytest.mark.parametrize(
    ("exc", "expected_message"),
    [
        (
            RuntimeError("Symlink loop from '/private/loop'"),
            "cannot resolve input path",
        ),
        (ValueError("embedded null byte"), "cannot resolve input path"),
        (
            OSError(13, "Permission denied"),
            "cannot resolve input path: Permission denied",
        ),
    ],
    ids=["runtime-error", "value-error", "os-error"],
)
def test_scan_root_resolution_failure_is_incomplete(
    tmp_path, capsys, monkeypatch, exc, expected_message
):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")

    def fail_resolve(self, *args, **kwargs):
        raise exc

    monkeypatch.setattr(Path, "resolve", fail_resolve)

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == "."
    assert diagnostic["line"] is None
    assert diagnostic["message"] == expected_message
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err


def test_cyclic_symlink_scan_root_is_incomplete(tmp_path, capsys):
    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    try:
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported on this platform")

    code, out, err = run_cli([str(loop_a), "--format", "json"], capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert "input path" in diagnostic["message"]
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err


@pytest.mark.parametrize(
    "failure_point",
    ["config_discovery", "config_explicit", "env_file", "gitignore"],
)
def test_path_stat_permission_error_is_incomplete(
    tmp_path, capsys, monkeypatch, failure_point
):
    env_path = write_project(tmp_path, "# no references\n", "VISIBLE=1\n")
    gitignore = tmp_path / ".gitignore"
    gitignore.write_text("ignored_dir/\n", encoding="utf-8")
    config_path = tmp_path / ".env-auditorrc"
    extra_args: list[str] = []
    if failure_point == "config_discovery":
        config_path.write_text('required_keys = ["MISSING"]\n', encoding="utf-8")
        denied = config_path
        expected_path = ".env-auditorrc"
    elif failure_point == "config_explicit":
        config_path = tmp_path / "custom.toml"
        config_path.write_text('required_keys = ["MISSING"]\n', encoding="utf-8")
        denied = config_path
        expected_path = "custom.toml"
        extra_args = ["--config", str(config_path)]
    elif failure_point == "env_file":
        denied = env_path
        expected_path = ".env.example"
    else:
        denied = gitignore
        expected_path = ".gitignore"

    deny_path_access(monkeypatch, denied)

    code, out, err = run_cli(
        scan_args(tmp_path, env_path, "--format", "json", *extra_args), capsys
    )

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == expected_path
    assert diagnostic["line"] is None
    expected_message = (
        "cannot access config file: Permission denied"
        if failure_point == "config_discovery"
        else "cannot access input path: Permission denied"
    )
    assert diagnostic["message"] == expected_message
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "Traceback" not in err
    assert "PASS" not in out


def test_scan_root_stat_value_error_is_incomplete(tmp_path, capsys, monkeypatch):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    scan_root = tmp_path.resolve()
    original_stat = Path.stat

    def fail_root_stat(self, *args, **kwargs):
        if self == scan_root:
            raise ValueError("embedded null character in path")
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fail_root_stat)

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == "."
    assert diagnostic["line"] is None
    assert diagnostic["message"] == "cannot resolve input path"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "Traceback" not in err
    assert "PASS" not in out


def test_scan_root_permission_error_is_incomplete(tmp_path, capsys, monkeypatch):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    scan_root = tmp_path.resolve()
    deny_path_access(monkeypatch, scan_root)

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == "."
    assert diagnostic["line"] is None
    assert diagnostic["message"] == "cannot access input path: Permission denied"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "Traceback" not in err
    assert "PASS" not in out


def test_transient_scan_root_stat_failure_is_incomplete(tmp_path, capsys, monkeypatch):
    (tmp_path / "app.py").write_text("# no env references\n", encoding="utf-8")
    (tmp_path / ".env-auditorrc").write_text(
        'required_keys = ["DATABASE_URL"]\n', encoding="utf-8"
    )
    scan_root = tmp_path.resolve()
    original_stat = Path.stat
    original_resolve_scan_root = cli._resolve_scan_root
    armed = False

    def resolve_scan_root(raw_path):
        nonlocal armed
        result = original_resolve_scan_root(raw_path)
        armed = True
        return result

    def fail_next_stat(self, *args, **kwargs):
        nonlocal armed
        if armed and self == scan_root:
            armed = False
            raise PermissionError(13, "Permission denied", str(self))
        return original_stat(self, *args, **kwargs)

    # Arm only after resolution: Python < 3.13's Path.resolve(strict=False)
    # calls Path.stat() internally and swallows non-loop OSErrors.
    monkeypatch.setattr(cli, "_resolve_scan_root", resolve_scan_root)
    monkeypatch.setattr(Path, "stat", fail_next_stat)

    code, out, err = run_cli([str(tmp_path), "--format", "json"], capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == "."
    assert diagnostic["line"] is None
    assert diagnostic["message"] == "cannot access input path: Permission denied"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "Traceback" not in err
    assert "PASS" not in out


def test_partial_env_read_failure_has_no_unproven_policy_findings(
    tmp_path, capsys, monkeypatch
):
    env_path = write_project(tmp_path, "# no references\n", "OLD_KEY=\n")
    unreadable_env = tmp_path / "production.env"
    unreadable_env.write_text("PROD_KEY=1\n", encoding="utf-8")
    config_path = tmp_path / ".env-auditorrc"
    config_path.write_text('required_keys = ["MISSING"]\n', encoding="utf-8")
    original_read_text = Path.read_text

    def deny_env_read(self, *args, **kwargs):
        if self == unreadable_env:
            raise PermissionError(13, "Permission denied", str(self))
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", deny_env_read)

    code, out, err = run_cli(
        scan_args(
            tmp_path,
            env_path,
            "--env",
            str(unreadable_env),
            "--format",
            "json",
        ),
        capsys,
    )

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    assert data["stale"] == []
    assert data["missing_values"] == []
    assert data["undocumented"] == []
    assert data["required_missing"] == []
    assert data["summary"]["stale"] == 0
    assert data["summary"]["missing_values"] == 0
    assert data["summary"]["required_missing"] == 0
    assert data["summary"]["undocumented"] == 0
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["path"] == "production.env"
    assert "OLD_KEY" not in out
    assert "MISSING" not in out
    assert "PASS" not in out
    assert "env-auditor: error:" in err

    text_code, text_out, _ = run_cli(
        scan_args(tmp_path, env_path, "--env", str(unreadable_env)), capsys
    )
    assert text_code == 2
    assert "Result: INCOMPLETE" in text_out
    assert "OLD_KEY" not in text_out
    assert "MISSING" not in text_out


def test_missing_configured_env_file_warns_and_scan_continues(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    missing_env = tmp_path / "missing.env"

    code, out, err = run_cli(
        scan_args(tmp_path, env_path, "--env", str(missing_env), "--format", "json"),
        capsys,
    )

    data = json.loads(out)
    assert code == 0
    assert data["status"] == "pass"
    assert data["exit_code"] == 0
    assert data["diagnostics"] == []
    assert "env-auditor: warning: env file not found:" in err
    assert "missing.env" in err


def test_all_env_files_missing_warns_and_reports_references_undocumented(
    tmp_path, capsys
):
    (tmp_path / "app.py").write_text('os.environ["VISIBLE"]\n', encoding="utf-8")

    code, out, err = run_cli([str(tmp_path), "--format", "json"], capsys)

    data = json.loads(out)
    assert code == 1
    assert data["status"] == "fail"
    assert [item["key"] for item in data["undocumented"]] == ["VISIBLE"]
    assert "env-auditor: warning: no env files found" in err


def test_valid_excluded_directory_is_skipped(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    (vendor / "hidden.py").write_text('os.environ["HIDDEN_KEY"]\n', encoding="utf-8")

    code, out, _ = run_cli(
        scan_args(tmp_path, env_path, "--exclude", "vendor", "--format", "json"),
        capsys,
    )

    data = json.loads(out)
    assert code == 0
    assert data["status"] == "pass"
    assert "HIDDEN_KEY" not in out


def test_unreadable_env_file_makes_scan_incomplete(tmp_path, capsys, monkeypatch):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    original_read_text = Path.read_text

    def deny_env_read(self, *args, **kwargs):
        if self == env_path:
            raise PermissionError(13, "Permission denied", str(self))
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", deny_env_read)

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == ".env.example"
    assert diagnostic["line"] is None
    assert diagnostic["message"] == "cannot access input path: Permission denied"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "env-auditor: warning: cannot read" not in err
    assert "Traceback" not in err
    assert "PASS" not in out


def test_multiple_unreadable_env_files_each_produce_diagnostic(
    tmp_path, capsys, monkeypatch
):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    production = tmp_path / "production.env"
    staging = tmp_path / "staging.env"
    production.write_text("PROD_KEY=1\n", encoding="utf-8")
    staging.write_text("STAGING_KEY=1\n", encoding="utf-8")
    unreadable = {production, staging}
    original_read_text = Path.read_text

    def deny_env_read(self, *args, **kwargs):
        if self in unreadable:
            raise PermissionError(13, "Permission denied", str(self))
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", deny_env_read)

    code, out, err = run_cli(
        scan_args(
            tmp_path,
            env_path,
            "--env",
            str(production),
            "--env",
            str(staging),
            "--format",
            "json",
        ),
        capsys,
    )

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostics = [d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"]
    assert [d["path"] for d in diagnostics] == ["production.env", "staging.env"]
    assert all(d["severity"] == "error" for d in diagnostics)
    assert all(d["line"] is None for d in diagnostics)
    assert all(
        d["message"] == "cannot access input path: Permission denied"
        for d in diagnostics
    )
    assert data["stale"] == []
    assert data["missing_values"] == []
    assert "PASS" not in out
    assert err.count("env-auditor: error:") == 2


def test_unreadable_gitignore_makes_scan_incomplete(tmp_path, capsys, monkeypatch):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    gitignore = tmp_path / ".gitignore"
    gitignore.write_text("ignored_dir/\n", encoding="utf-8")
    original_read_text = Path.read_text

    def deny_gitignore_read(self, *args, **kwargs):
        if self == gitignore:
            raise PermissionError(13, "Permission denied", str(self))
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", deny_gitignore_read)

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == ".gitignore"
    assert diagnostic["line"] is None
    assert diagnostic["message"] == "cannot access input path: Permission denied"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "Traceback" not in err
    assert "PASS" not in out


@pytest.mark.parametrize(
    ("failure_point", "expected_path"),
    [
        ("config_resolve", "custom.toml"),
        ("env_resolve", ".env.example"),
        ("exclude_resolve", "vendor"),
    ],
)
@pytest.mark.parametrize(
    "exc",
    [
        RuntimeError("Symlink loop from '/private/loop'"),
        ValueError("embedded null byte"),
    ],
    ids=["runtime-error", "value-error"],
)
def test_preflight_resolution_failures_are_incomplete(
    tmp_path, capsys, monkeypatch, failure_point, expected_path, exc
):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    config_path = tmp_path / "custom.toml"
    exclude_path = tmp_path / "vendor"
    original_resolve = Path.resolve

    def deny_resolve(self, *args, **kwargs):
        denied = {
            "config_resolve": config_path,
            "env_resolve": env_path,
            "exclude_resolve": exclude_path,
        }[failure_point]
        if self == denied:
            raise exc
        return original_resolve(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", deny_resolve)

    extra_args: list[str] = []
    if failure_point == "config_resolve":
        extra_args = ["--config", str(config_path)]
    elif failure_point == "exclude_resolve":
        extra_args = ["--exclude", str(exclude_path)]
    code, out, err = run_cli(
        scan_args(tmp_path, env_path, "--format", "json", *extra_args), capsys
    )

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == expected_path
    assert diagnostic["line"] is None
    assert diagnostic["message"] == "cannot resolve input path"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "Traceback" not in err
    assert "PASS" not in out


def test_relative_config_resolution_failure_preserves_project_path(
    tmp_path, capsys, monkeypatch
):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    relative_config = Path("custom.toml")
    original_resolve = Path.resolve

    def deny_relative_config(self, *args, **kwargs):
        if self == relative_config:
            raise ValueError("embedded null byte")
        return original_resolve(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", deny_relative_config)

    code, out, err = run_cli(
        scan_args(
            tmp_path,
            env_path,
            "--config",
            str(relative_config),
            "--format",
            "json",
        ),
        capsys,
    )

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["path"] == "custom.toml"
    assert diagnostic["message"] == "cannot resolve input path"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "PASS" not in out


@pytest.mark.parametrize(
    ("config_mode", "expected_path"),
    [
        ("auto", ".env-auditorrc"),
        ("explicit", "custom.toml"),
    ],
)
def test_unreadable_config_makes_scan_incomplete(
    tmp_path, capsys, monkeypatch, config_mode, expected_path
):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    config_name = ".env-auditorrc" if config_mode == "auto" else "custom.toml"
    config_path = tmp_path / config_name
    config_path.write_text('required_keys = ["MISSING"]\n', encoding="utf-8")
    deny_file_reads(monkeypatch, config_path)

    extra_args = ["--config", str(config_path)] if config_mode == "explicit" else []
    code, out, err = run_cli(
        scan_args(tmp_path, env_path, "--format", "json", *extra_args), capsys
    )

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == expected_path
    assert diagnostic["line"] is None
    assert diagnostic["message"] == "cannot read config file: Permission denied"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "Traceback" not in err
    assert "PASS" not in out


def test_malformed_config_makes_scan_incomplete(tmp_path, capsys, monkeypatch):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    config_path = tmp_path / ".env-auditorrc"
    config_path.write_text('required_keys = ["MISSING"]\n', encoding="utf-8")
    original_parse = config_module._parse_toml_file

    def fail_parse(path, is_pyproject):
        if path == config_path:
            raise ValueError("invalid TOML")
        return original_parse(path, is_pyproject=is_pyproject)

    monkeypatch.setattr(config_module, "_parse_toml_file", fail_parse)

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == ".env-auditorrc"
    assert diagnostic["line"] is None
    assert diagnostic["message"] == "could not parse config file"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "Traceback" not in err
    assert "PASS" not in out


def test_oversized_config_makes_scan_incomplete(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    config_path = tmp_path / ".env-auditorrc"
    config_path.write_bytes(b"#" * (CONFIG_FILE_SIZE_LIMIT + 1))

    code, out, err = run_cli(scan_args(tmp_path, env_path, "--format", "json"), capsys)

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["path"] == ".env-auditorrc"
    assert diagnostic["line"] is None
    assert diagnostic["message"] == "config file exceeds 512 KB size limit"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "Traceback" not in err
    assert "PASS" not in out


def test_env_path_with_embedded_nul_is_incomplete(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    bad_env_path = tmp_path / "bad\0path"

    code, out, err = run_cli(
        scan_args(tmp_path, env_path, "--env", str(bad_env_path), "--format", "json"),
        capsys,
    )

    data = json.loads(out)
    assert code == 2
    assert data["status"] == "incomplete"
    assert data["exit_code"] == 2
    assert data["result"] == "fail"
    diagnostic = next(
        d for d in data["diagnostics"] if d["code"] == "INPUT_PATH_INVALID"
    )
    assert diagnostic["severity"] == "error"
    assert diagnostic["line"] is None
    assert "\x00" not in diagnostic["path"]
    assert diagnostic["message"] == "cannot resolve input path"
    assert str(tmp_path) not in diagnostic["message"]
    assert "env-auditor: error:" in err
    assert "Traceback" not in err
    assert "PASS" not in out


def test_env_path_directory_is_rejected(tmp_path, capsys):
    write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    env_dir = tmp_path / "envdir"
    env_dir.mkdir()

    with pytest.raises(SystemExit) as exc:
        main([str(tmp_path), "--env", str(env_dir), "--format", "json"])

    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "env-auditor: error: Env path is not a file:" in err
    assert "envdir" in err


def test_explicit_config_directory_is_rejected(tmp_path, capsys):
    env_path = write_project(tmp_path, 'os.environ["VISIBLE"]\n', "VISIBLE=1\n")
    config_dir = tmp_path / "config_dir"
    config_dir.mkdir()

    with pytest.raises(SystemExit) as exc:
        main(scan_args(tmp_path, env_path, "--config", str(config_dir)))

    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "Config file not found:" in err
    assert "config_dir" in err


def test_resolve_exclude_dirs_empty_list(tmp_path):
    assert _resolve_exclude_dirs([], tmp_path) == []


def test_project_path_outside_root_uses_basename(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.toml"

    assert _project_path(outside, root) == "outside.toml"
    assert _project_path(Path(outside.anchor), root) == "."


def test_preflight_oserror_without_filename_uses_root_path(tmp_path):
    diagnostic = _preflight_diagnostic(OSError(13, "Permission denied"), tmp_path)

    assert diagnostic.path == "."
    assert diagnostic.message == "cannot access input path: Permission denied"


def test_build_config_oserror_from_discovery_uses_root_path(tmp_path, monkeypatch):
    def fail_load(root):
        raise OSError(13, "Permission denied")

    monkeypatch.setattr(cli, "load_config", fail_load)
    args = _build_parser().parse_args([str(tmp_path)])

    cfg, diagnostic = _build_config(args, tmp_path)

    assert cfg.env_files == [".env.example"]
    assert diagnostic is not None
    assert diagnostic.path == "."
    assert diagnostic.message == "cannot access input path: Permission denied"

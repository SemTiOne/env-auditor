from __future__ import annotations

import json
from pathlib import Path

import pytest

from env_auditor.cli import main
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
    import env_auditor.scanner as sc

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

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tinyjail_py import SandboxReport, TinyJailError, find_binary, run_sandbox


def test_find_binary_missing(tmp_path: Path) -> None:
    with pytest.raises(TinyJailError):
        find_binary(tmp_path / "missing_tinyjail")


def test_run_sandbox_parses_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake_bin = tmp_path / "tinyjail"
    fake_bin.write_text("", encoding="utf-8")

    sample = {
        "status": "ok",
        "status_code": 0,
        "exit_code": 0,
        "term_signal": 0,
        "timed_out": False,
        "canary_triggered": False,
        "canary_detail": "",
        "wall_time_ms": 12,
        "peak_memory_bytes": 4096,
        "error": {"os_error": 0, "message": ""},
        "stdout": "hello\n",
        "stderr": "",
        "audit_events": [{"kind": 1, "os_error": 13, "port": 0, "blocked": True, "syscall": "openat", "target": "/etc/shadow"}],
        "workspace_scratch_dir": "/tmp/ws_1",
        "diff": [{"kind": "created", "size_bytes": 5, "path": "out.txt"}],
    }

    def fake_run(cmd: list[str], capture_output: bool, text: bool, encoding: str, check: bool) -> subprocess.CompletedProcess[str]:
        assert "--json" in cmd
        assert capture_output and text and encoding == "utf-8" and not check
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=json.dumps(sample), stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    report = run_sandbox("/bin/echo", ["hello"], flags=["--ro", "/usr"], binary_path=fake_bin)
    assert isinstance(report, SandboxReport)
    assert report.status == "ok"
    assert report.stdout == "hello\n"
    assert len(report.audit_events) == 1
    assert report.audit_events[0].target == "/etc/shadow"
    assert len(report.diff) == 1
    assert report.diff[0].kind == "created"


def test_run_sandbox_bad_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake_bin = tmp_path / "tinyjail"
    fake_bin.write_text("", encoding="utf-8")

    def fake_run(cmd: list[str], capture_output: bool, text: bool, encoding: str, check: bool) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=cmd, returncode=2, stdout="{not-json", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(TinyJailError):
        run_sandbox("/bin/echo", binary_path=fake_bin)


def test_live_binary_version_if_built() -> None:
    env_bin = os.environ.get("TINYJAIL_BIN")
    if not env_bin or not Path(env_bin).is_file():
        pytest.skip("TINYJAIL_BIN not set")
    proc = subprocess.run([env_bin, "--version"], capture_output=True, text=True, encoding="utf-8", check=False)
    assert proc.returncode == 0
    assert "tinyjail" in proc.stdout

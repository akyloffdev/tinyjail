from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


class TinyJailError(RuntimeError):
    def __init__(self, message: str, exit_code: int | None = None) -> None:
        super().__init__(message)
        self.exit_code = exit_code


@dataclass(frozen=True, slots=True)
class AuditEvent:
    kind: int
    os_error: int
    port: int
    blocked: bool
    syscall: str
    target: str


@dataclass(frozen=True, slots=True)
class DiffEntry:
    kind: str
    size_bytes: int
    path: str


@dataclass(frozen=True, slots=True)
class SandboxReport:
    status: str
    status_code: int
    exit_code: int
    term_signal: int
    timed_out: bool
    canary_triggered: bool
    canary_detail: str
    wall_time_ms: int
    peak_memory_bytes: int
    error_os_error: int
    error_message: str
    stdout: str
    stderr: str
    audit_events: list[AuditEvent]
    workspace_scratch_dir: str
    diff: list[DiffEntry]


def find_binary(explicit_path: Path | None = None) -> Path:
    if explicit_path is not None:
        if not explicit_path.is_file():
            raise TinyJailError(f"tinyjail binary not found: {explicit_path}")
        return explicit_path

    env_bin = os.environ.get("TINYJAIL_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if not candidate.is_file():
            raise TinyJailError(f"TINYJAIL_BIN does not exist: {candidate}")
        return candidate

    which_bin = shutil.which("tinyjail")
    if which_bin is not None:
        return Path(which_bin)

    repo_root = Path(__file__).resolve().parents[2]
    local_candidates = [
        repo_root / "build" / "tinyjail",
        repo_root / "build" / "tinyjail.exe",
        repo_root / "build" / "Release" / "tinyjail.exe",
        repo_root / "build" / "Debug" / "tinyjail.exe",
    ]
    for item in local_candidates:
        if item.is_file():
            return item

    raise TinyJailError("unable to locate native tinyjail binary")


def parse_report(raw_json: str) -> SandboxReport:
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise TinyJailError(f"invalid JSON output from tinyjail: {exc}") from exc
    if not isinstance(payload, dict):
        raise TinyJailError("unexpected JSON root type from tinyjail")

    err_obj = payload.get("error", {})
    if not isinstance(err_obj, dict):
        raise TinyJailError("invalid error object in JSON report")

    audit_raw = payload.get("audit_events", [])
    diff_raw = payload.get("diff", [])
    if not isinstance(audit_raw, list) or not isinstance(diff_raw, list):
        raise TinyJailError("invalid list fields in JSON report")

    events = [
        AuditEvent(
            kind=int(ev["kind"]), os_error=int(ev["os_error"]), port=int(ev["port"]),
            blocked=bool(ev["blocked"]), syscall=str(ev["syscall"]), target=str(ev["target"]),
        )
        for ev in audit_raw
    ]
    diffs = [
        DiffEntry(kind=str(de["kind"]), size_bytes=int(de["size_bytes"]), path=str(de["path"]))
        for de in diff_raw
    ]
    return SandboxReport(
        status=str(payload["status"]),
        status_code=int(payload["status_code"]),
        exit_code=int(payload["exit_code"]),
        term_signal=int(payload["term_signal"]),
        timed_out=bool(payload["timed_out"]),
        canary_triggered=bool(payload.get("canary_triggered", False)),
        canary_detail=str(payload.get("canary_detail", "")),
        wall_time_ms=int(payload["wall_time_ms"]),
        peak_memory_bytes=int(payload["peak_memory_bytes"]),
        error_os_error=int(err_obj.get("os_error", 0)),
        error_message=str(err_obj.get("message", "")),
        stdout=str(payload.get("stdout", "")),
        stderr=str(payload.get("stderr", "")),
        audit_events=events,
        workspace_scratch_dir=str(payload.get("workspace_scratch_dir", "")),
        diff=diffs,
    )


def run_sandbox(
    program: str | Path,
    program_args: list[str] | None = None,
    flags: list[str] | None = None,
    binary_path: Path | None = None,
) -> SandboxReport:
    if not str(program):
        raise TinyJailError("target program must not be empty")
    binary = find_binary(binary_path)
    cmd = [str(binary), "--json", *(flags or []), "--", str(program), *(program_args or [])]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", check=False)
    if not proc.stdout.strip():
        raise TinyJailError(f"tinyjail produced no JSON output: {proc.stderr.strip()}", exit_code=proc.returncode)
    return parse_report(proc.stdout)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        binary = find_binary()
    except TinyJailError as exc:
        print(f"tinyjail-py: {exc}", file=sys.stderr)
        return 2
    proc = subprocess.run([str(binary), *args], check=False)
    return proc.returncode

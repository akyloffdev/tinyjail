[![Release](https://img.shields.io/github/v/release/akyloffdev/tinyjail)](https://github.com/akyloffdev/tinyjail/releases)
[![CI](https://github.com/akyloffdev/tinyjail/actions/workflows/ci.yml/badge.svg)](https://github.com/akyloffdev/tinyjail/actions/workflows/ci.yml)
![C11](https://img.shields.io/badge/C-11-blue)
![Platforms](https://img.shields.io/badge/platforms-Windows%2010%2F11%20%7C%20Linux-lightgrey)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

`tinyjail` is a native zero-dependency C11 process sandbox and embeddable static library (`libtinyjail`) built directly on OS isolation primitives (`AppContainer`/`LPAC` and Job Objects on Windows 10/11, `Landlock` and `seccomp-bpf` without user namespaces on Linux). It enforces fail-closed semantics (`TJ_ERR_UNSUPPORTED_OS` and non-zero exit) whenever a requested kernel or OS confinement primitive is unavailable.

## Quick Start

### Windows (`.exe`)

1. Download `tinyjail-windows-x64.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/akyloffdev/tinyjail/releases).
2. Verify the archive hash and extract the files:

```powershell
Get-FileHash .\tinyjail-windows-x64.zip -Algorithm SHA256
Expand-Archive .\tinyjail-windows-x64.zip -DestinationPath .\tinyjail-win64
```

3. Run a command inside an isolated `AppContainer` (`LPAC` enabled by default, no network, no child processes, sanitized environment):

```powershell
.\tinyjail.exe --verbose -- C:\Windows\System32\cmd.exe /c echo ok
.\tinyjail.exe --rx C:\work\tools --rw C:\work\scratch --cwd C:\work\scratch -- C:\work\tools\tool.exe --flag
.\tinyjail.exe --ephemeral --cwd C:\work\repo --rx C:\work\tools -- C:\work\tools\runner.exe
```

- Drag-and-drop: dropping an executable onto `tinyjail.exe` in Explorer opens a standalone console, prints the execution summary, and waits for `Press Enter to exit...`.
- SmartScreen notice: release binaries are unsigned, so Windows Defender SmartScreen may prompt for confirmation on first launch; always verify `SHA256SUMS.txt` before executing.

### Linux

1. Download `tinyjail-linux-x64.tar.gz` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/akyloffdev/tinyjail/releases), verify the checksum, and unpack:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf tinyjail-linux-x64.tar.gz
chmod +x tinyjail
```

2. Grant read-execute paths needed by the dynamic linker and target binary:

```sh
./tinyjail --rx /lib --rx /lib64 --rx /usr/lib --ro /etc/ld.so.cache -- /usr/bin/env
./tinyjail --rx /lib --rx /usr/lib --ro /etc/ld.so.cache --net ports --allow-tcp-connect 443 -- /usr/bin/curl -I https://example.com
```

## Verified Windows Output Examples

Baseline isolation probe (filesystem, environment scrubbing, network, clipboard, child process creation):

```text
read_secret: blocked code=5
write_rx: blocked code=5
env_aws: absent code=203
env_gh: absent code=203
net_loopback: blocked (WSAStartup returned error directly)
clipboard: open_denied code=5
spawn_child: blocked CreateProcessW code=367
tinyjail summary: status=ok exit=0 signal=0 wall_ms=31 peak_mem=1044480
```

Note on `net_loopback`: inside an `AppContainer` without network capabilities, `WSAStartup` fails and returns an error code directly rather than setting `GetLastError` for a subsequent `connect`.

File canary trap (`--canary-file C:\...\sandbox_test\decoy.env`):

```text
tinyjail: ALERT: canary trap triggered: canary file accessed: C:\...\sandbox_test\decoy.env
tinyjail summary: status=canary trap triggered exit=-1 signal=0 wall_ms=16 peak_mem=831488
```

Memory limit (`--max-mem 32M`):

```text
alloc_32m: stopped code=1455 allocated_mb=24
tinyjail summary: status=ok exit=0 signal=0 wall_ms=16 peak_mem=26152960
```

Output cap (`--max-output`):

```text
tinyjail: resource limit violation: child output exceeded max_output_bytes (os_error=0)
tinyjail summary: status=resource limit violation exit=1 signal=0 wall_ms=0 peak_mem=831488
```

Wall-clock timeout (`--max-wall 1`):

```text
tinyjail: execution timed out: execution exceeded wall time limit (os_error=0)
tinyjail summary: status=execution timed out exit=1 signal=0 wall_ms=1016 peak_mem=831488
```

Ephemeral workspace diff (`--ephemeral --cwd C:\...\sandbox_test\ws`):

```text
tinyjail diff: 3 file change(s)
  [modified] existing.txt (16 bytes)
  [created] new_file.txt (11 bytes)
  [created] sub_new\nested.txt (6 bytes)
```

## CLI flag

Option parsing stops at `--` or at the first positional `<program>` argument; all subsequent flags and arguments are forwarded verbatim to the child

| Flag | Description | Default |
| --- | --- | --- |
| `--ro <path>` | Allow read-only access to `<path>` | Denied |
| `--rx <path>` | Allow read and execute access to `<path>` | Denied |
| `--rw <path>` | Allow read and write access to `<path>` | Denied |
| `--cwd <path>` | Set child working directory | Inherited |
| `--env-allow <name>` | Allow a specific host env variable (dangerous loader vars blocked) | Stripped |
| `--env-set <KEY=VALUE>` | Set an explicit env variable inside the sandbox | None |
| `--net <none\|ports\|full>` | Network isolation mode | `none` |
| `--allow-tcp-connect <port>` | Allow outbound TCP port (implies `--net ports`) | None |
| `--allow-tcp-bind <port>` | Allow listening TCP port (implies `--net ports`) | None |
| `--allow-udp-port <port>` | Allow UDP port (implies `--net ports`) | None |
| `--ipc <isolated\|socketpair\|host>` | IPC isolation mode | `isolated` |
| `--tty <piped\|direct>` | Standard stream / TTY mode | `piped` |
| `--no-lpac` | Disable strict LPAC on Windows (`S-1-15-2-1` stays enabled) | LPAC on |
| `--allow-child-procs` | Allow the sandboxed process to spawn children | Disallowed |
| `--canary-env <name>` | Inject decoy env trap scanned in child `stdout`/`stderr` | None |
| `--canary-file <path>` | Place decoy file trap monitored with `inotify`/NTFS oplock | None |
| `--audit` | Trace blocked accesses via `ptrace` (Linux only) | Off |
| `--learn-policy <file>` | Trace and export minimal policy JSON to `<file>` (Linux only) | Off |
| `--ephemeral` | Run in an isolated scratch copy of `--cwd` and compute diff | Direct |
| `--commit` | Commit ephemeral changes back to `--cwd` (implies `--ephemeral`) | Off |
| `--commit-to <dir>` | Commit ephemeral changes to `<dir>` (implies `--ephemeral`) | Off |
| `--keep-scratch` | Retain ephemeral scratch directory after exit (implies `--ephemeral`) | Discard |
| `--max-mem <bytes\|K\|M\|G>` | Process/job memory limit (`0` = unset) | `0` |
| `--max-cpu <seconds>` | CPU time limit (`0` = unset) | `0` |
| `--max-wall <seconds>`, `--timeout <seconds>` | Wall-clock timeout (`0` = unset) | `0` |
| `--max-fsize <bytes\|K\|M\|G>` | Maximum file write size (`0` = unset) | `0` |
| `--max-output <bytes\|K\|M\|G>` | Maximum captured `stdout` + `stderr` bytes (`0` = unset) | `0` |
| `--max-procs <count>` | Maximum active processes (`0` = unset) | `0` |
| `--max-fds <count>` | Maximum open file descriptors (`0` = unset) | `0` |
| `--json` | Emit machine-readable JSON report to `stdout` | Off |
| `-v`, `--verbose` | Print execution summary to `stderr` | Off |
| `-h`, `--help` | Print CLI usage | - |
| `-V`, `--version` | Print `tinyjail` version and ABI version | - |

`--commit` and `--commit-to <dir>` are mutually exclusive; `--commit` requires `--cwd`.

## Exit Codes

| Code | meaning |
| --- | --- |
| `0` | Sandboxed process exited `0` with `TJ_OK` |
| `1..255` | Propagated non-zero child exit code (`TJ_ERR_CHILD_FAILED`) |
| `2` | Invalid CLI arguments, conflicting flags, or missing target program |
| `123` | Canary trap triggered (`TJ_ERR_CANARY_TRIGGERED`) |
| `124` | Execution exceeded `--max-wall` (`TJ_ERR_TIMEOUT`) |
| `125` | Sandbox setup, path check, permission, output limit, unsupported OS primitive, or commit failure |
| `126` | Child process spawn / `execve` / `CreateProcessW` failed (`TJ_ERR_SPAWN_FAILED`) |
| `128 + sig` | Child terminated by signal (`128 + (term_signal & 0x7F)`) |

## Platform support and Limitations

### Linux landlock ABI Matrix

| Landlock ABI | Kernel | Capabilities Enabled |
| --- | --- | --- |
| `< 1` | `< 5.13` or disabled | Fails closed with `TJ_ERR_UNSUPPORTED_OS` |
| `1+` | `5.13+` | Filesystem read/write/execute path confinement (`O_PATH` rules) |
| `2+` | `5.19+` | Cross-directory `rename`/`link` control (`LANDLOCK_ACCESS_FS_REFER`) |
| `3+` | `6.2+` | File truncation restriction (`LANDLOCK_ACCESS_FS_TRUNCATE`) |
| `4+` | `6.7+` | TCP bind/connect port allowlists and `--net none` TCP enforcement |
| `5+` | `6.10+` | Device `ioctl` confinement (`LANDLOCK_ACCESS_FS_IOCTL_DEV`) |
| `6+` | `6.12+` | Abstract Unix socket and cross-sandbox signal scoping (`TJ_IPC_ISOLATED`) |
| `9+` | `7.0+` | Unix socket path resolution restriction (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`) |
| `10+` | `7.2+` | UDP bind/send port filtering (`--allow-udp-port`; fails closed on ABI `< 10`) |

### Honest Limitations

- Windows non-admin ACL scoping: `SetNamedSecurityInfoW` requires ownership or `WRITE_DAC` on custom paths. For `--ro`, `--rx`, and the target executable, `tinyjail` inspects the existing DACL for `S-1-15-2-2` (`ALL RESTRICTED APPLICATION PACKAGES`, plus `S-1-15-2-1` `ALL APPLICATION PACKAGES` under `--no-lpac`) and skips mutation if access is already present; otherwise `ERROR_ACCESS_DENIED` fails closed with the offending path.
- Stale ACEs on hard crash: ACLs added for an `AppContainer` SID are revoked on normal exit, and stale `tinyjail_*` container profiles are swept on the next run, but an uncatchable supervisor termination (`SIGKILL`/power loss) can leave package ACEs on mutated paths.
- Windows unsupported flags (fail closed with `TJ_ERR_UNSUPPORTED_OS`): `--net ports` and port flags, `--max-fsize`, `--max-fds`, `--tty direct`, `--audit`, and `--learn-policy`.
- GUI and Electron apps: unsupported due to `DETACHED_PROCESS`, `SW_HIDE`, `JOB_OBJECT_UILIMIT_*`, and lack of window-station/GPU brokering.
- Policy export only: `--learn-policy <file>` writes a learned JSON file; there is no `--policy <file>` JSON loader yet.
- `--canary-env` detection scope: detects leaked token bytes in captured `stdout` and `stderr`; in-memory reads without output or exfiltration over allowed network sockets are not intercepted.
- OS scope: Linux and Windows 10/11 only; macOS is not supported.
- `seccomp-bpf` model: uses a denylist for kernel/escape syscalls, `ioctl(TIOCSTI/TIOCLINUX)`, and restricted socket families/types rather than a minimal per-binary syscall allowlist.
- Threat model: shares the host OS kernel (not a VM or hypervisor).
- Ephemeral workspace bounds: tracks up to `4096` entries and `32` directory levels, and rejects symlinks, reparse points, and special files.

## Internals Notes

- Windows `ERROR_ENVVAR_NOT_FOUND` (`203`) in `CreateProcessW`: avoided by building the clean environment block after `CreateAppContainerProfile`, forwarding `SYSTEMDRIVE`, and pointing `USERPROFILE`, `LOCALAPPDATA`, `APPDATA`, `TEMP`, and `TMP` to `GetAppContainerFolderPath`.
- NTFS oplock canary deadlock avoidance: uses the 24-byte `REQUEST_OPLOCK_OUTPUT_BUFFER` layout (`StructureVersion`/`StructureLength` initialized) and closes `oplock_handle` after `TerminateJobObject` and before `WaitForSingleObject` so oplock breaks do not stall process teardown.
- Pipe reader thread shutdown: calls `CancelSynchronousIo` on blocked `ReadFile` threads before returning so stack-allocated reader contexts never suffer use-after-return.
- Linux `O_PATH | O_NOFOLLOW`: `openat(..., O_PATH | O_NOFOLLOW)` returns a symlink fd rather than `ELOOP`, so path canonicalization explicitly checks `fstat` and rejects `S_ISLNK`.
- Linux `seccomp-bpf` hardening: matches the lower 32 bits of `ioctl` `cmd` to block `TIOCSTI`/`TIOCLINUX` upper-bit bypasses and restricts `socketpair(AF_UNIX, ...)` to `SOCK_STREAM` when external Unix sockets are disabled.
- MSVC stack usage: `tj_audit_generate_policy_json` allocates `tj_learned_path_t` arrays on the heap (`calloc`) to stay well under MSVC's 1 MB default stack.
- Sanitizer child probes: `tests/asan_opts.c` defines `__asan_default_options(void)` returning `"detect_leaks=0"` when `TINYJAIL_ENABLE_SANITIZERS` is enabled (non-MSVC) so `LeakSanitizer` does not invoke `fork()`/`ptrace()` inside `seccomp`-confined test children while keeping clean-room env stripping intact.

## Building and Testing

Windows (MSVC or MinGW-w64):

```powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Linux Release:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Linux with ASan and UBSan:

```sh
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DTINYJAIL_ENABLE_SANITIZERS=ON
cmake --build build-san -j
ASAN_OPTIONS=detect_leaks=0 ctest --test-dir build-san --output-on-failure
```

Python wrapper tests and linter:

```sh
python -m pip install ".[dev]"
ruff check python
TINYJAIL_BIN=./build/tinyjail pytest
```

## Repository Layout

```text
.
├── .github/workflows/ci.yml
├── .github/workflows/release.yml
├── cmake/CompilerFlags.cmake
├── include/tinyjail/tinyjail.h
├── src/
│   ├── cli_main.c
│   ├── tj_core.h
│   ├── core/
│   └── platform/
├── python/
│   ├── tinyjail_py/
│   └── tests/
├── tests/
├── CMakeLists.txt
├── pyproject.toml
└── LICENSE
```

## License

MIT © 2026 akyloffdev

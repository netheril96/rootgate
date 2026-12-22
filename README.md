# `rootgate`

On-demand Linux root privilege broker with interactive per-command approval, time-restricted auto-approve, and zero-copy `SCM_RIGHTS` standard I/O passing.

`rootgate` lets an operator open a temporary privileged session in their own terminal (`rootgate serve`) while non-TTY callers—such as scripts, build tools, or AI coding agents—submit commands over a hardened Unix domain socket (`rootgate run`) without needing Polkit, D-Bus agents, `sudoers` `NOPASSWD` rules, or a controlling TTY on the client side.

## Features

- **Mode 1 — Time-restricted auto-approve**:
  - Start with `--auto <duration>` (monotonic `Instant` lease, `1s..=24h`; reverts to manual prompts on expiry).
  - Or run unattended with `--auto-only <duration>` (requires no TTY; on expiry immediately closes the listener, rejects new/unapproved requests, drains in-flight approved commands, unlinks the socket, and exits `0`).
  - Grant or revoke auto-approve live from the operator console (`a <duration>`, `s`/`stop`/`m`/`manual`).
- **Mode 2 — Manual per-command approval**:
  - Displays sanitized caller PID/UID/GID/comm, `cwd`, and `argv` (with an explicit indexed argument table whenever any argument is modified, empty, or contains whitespace/quotes).
  - Requires explicit `y`/`yes` per command; defaults fail-closed to deny on `n`/`no`, empty Enter, or operator EOF (and re-prompts without approving on unrecognized input).
- **Zero-copy `SCM_RIGHTS` stdio passing**:
  - Client passes `stdin`, `stdout`, and `stderr` directly to the approved child via kernel file descriptors (`MSG_CMSG_CLOEXEC`)—binary-safe, zero userspace stdio proxying, native pipe EOF/`SIGPIPE`, and zero backpressure deadlocks on cancellation.
- **Clean execution & process-group cancellation**:
  - Executes directly via `fork`/`exec` (no shell) with a fixed clean root environment (`PATH`, `HOME`, `USER`, `LOGNAME`, `TERM`) and isolated process groups (`process_group(0)`).
  - Cancels the entire process group (`SIGTERM` -> `--cancel-grace` -> `SIGKILL`, verifying full PGID exit including `SIGTERM`-ignoring grandchildren) on client `SIGINT`/`SIGTERM`, client disconnect, or server shutdown (double `Ctrl+C` escalates immediately to `SIGKILL`).
- **Fail-closed JSONL audit logging (`--audit-log`)**:
  - Opens regular files only (`0600`, `O_NOFOLLOW`, `O_CLOEXEC`), records decisions before executing commands, and latches into a fail-closed poisoned state on any runtime write error.

## Requirements

- Linux only (enforced at compile time).
- Rust toolchain supporting Edition 2024.
- `#![forbid(unsafe_code)]` across the entire crate.

## Build & Install

```bash
cargo build --release
# Binary is at ./target/release/rootgate
sudo install -m 0755 target/release/rootgate /usr/local/bin/rootgate
```

## Usage

### 1. Start the operator broker (`rootgate serve`)

Launch as root in an operator terminal (e.g., via `run0` or `sudo`):

```bash
# Manual per-command approval (Mode 2) for your user via sudo ($SUDO_UID / $SUDO_GID)
sudo rootgate serve

# Via run0 (pass --allow-uid explicitly; primary GID resolved from /etc/passwd)
run0 rootgate serve --allow-uid "$(id -u)"

# Start with a 15-minute auto-approve window that reverts to manual prompts on expiry (Mode 1)
run0 rootgate serve --allow-uid "$(id -u)" --auto 15m

# Unattended 10-minute auto-approve window (no TTY required; exits cleanly on expiry)
run0 rootgate serve --allow-uid "$(id -u)" --auto-only 10m

# With JSONL audit logging and custom socket path / cancel grace
run0 rootgate serve \
  --allow-uid "$(id -u)" \
  --socket /run/rootgate/sock \
  --audit-log /var/log/rootgate-audit.jsonl \
  --cancel-grace 5s
```

Notes:
- `--allow-uid` is mandatory if `$SUDO_UID` is not set, and `0` (root) is always rejected.
- If `--allow-uid` is passed explicitly without `--allow-gid`, `$SUDO_GID` is intentionally ignored and the target user's primary GID is read from `/etc/passwd` (non-`/etc/passwd` NSS users should pass `--allow-gid` explicitly).
- The default socket path is `/run/rootgate/sock` (overrideable via `--socket` or `ROOTGATE_SOCKET`). The socket must reside in a dedicated root-owned directory (e.g. `/run/rootgate/sock`); shared directories like `/run` (`0755`) are rejected without mutating their permissions.

### 2. Submit commands (`rootgate run`)

From any unprivileged shell, script, or non-TTY agent running as the allowed UID:

```bash
rootgate run -- systemctl status nginx
rootgate run --chdir /etc/nginx -- nginx -t
cat config.bin | rootgate run -- tee /etc/myservice/config.bin > /dev/null
ROOTGATE_SOCKET=/run/rootgate/sock rootgate run -- journalctl -n 50 --no-pager
```

Exit codes returned by `rootgate run`:
- `0..=255`: remote command exit status (`128 + sig` for signals `1..=127`, clamped to `255`).
- `126`: request denied by operator, expired window, queue full, or audit failure.
- `125`: broker, connection, stdio validation, or protocol error.
- `130`: interrupted by double `SIGINT` (or `SIGINT` before approval).

### 3. Interactive operator console commands

At an active approval prompt (`Approve? [y/N/a <dur>]: `):
- `y` / `yes`: approve this command once.
- `n` / `no` / empty Enter: deny this command (fail-closed).
- `a <dur>` / `auto <dur>` (e.g. `a 15m`, `a 1h30m`): approve this command **and** enable timed auto-approve (`1s..=24h`).

While idle (between prompts):
- `a <dur>` / `auto <dur>`: start or replace a timed auto-approve lease.
- `s` / `stop` / `m` / `manual`: revoke auto-approve immediately and return to manual mode.
- `status` / `?`: print current mode, remaining lease time, and active command count.
- `q` / `quit` (or `Ctrl+D` / `Ctrl+C`): stop accepting requests, cancel running commands, and shut down cleanly.
- Second `Ctrl+C`: escalate immediately from `SIGTERM` to `SIGKILL` for all running command process groups.

## Security Model & Accepted Limitations

- **Socket & peer authentication**: Walks every ancestor directory from `/` to the parent with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, verifying root ownership and non-group/world-writable modes (`mode & 0o022 == 0`), refuses to mutate existing shared parents (`mode & 0o027 != 0`), binds inside a locked-down `0700` parent before applying `0660 root:<allowed_gid>` on the socket and `0750 root:<allowed_gid>` on the parent, and verifies kernel `SO_PEERCRED` (`uid == allowed_uid && pid > 0`) before reading any bytes.
- **Stale socket & cleanup safety**: Unlinks an existing socket only when `fstatat(..., AT_SYMLINK_NOFOLLOW)` confirms `S_IFSOCK` and non-blocking `connect()` fails specifically with `ECONNREFUSED`. `SocketGuard` verifies `(st_dev, st_ino)` before unlinking on shutdown.
- **`SCM_RIGHTS` FD hygiene**: Receives FDs with `MSG_CMSG_CLOEXEC`, unconditionally drains ancillary FDs into `OwnedFd` before error checks (preventing FD leaks even on `MSG_CTRUNC`), rejects `O_PATH`, `O_NONBLOCK`, incompatible access modes, directories, block devices, `/dev/ptmx` (rejected before `isatty`), and arbitrary character devices (accepting only pipes/FIFOs, regular files, sockets, `/dev/null`, and non-`/dev/ptmx` TTYs). Closed client standard FDs (`<&-`, `>&-`, `2>&-`) are safely bound to `/dev/null` by the Rust runtime before `rootgate run` initializes Tokio or connects (with synchronous `fcntl(F_GETFL)` validation kept as defense-in-depth).
- **Terminal & prompt hardening**: Escapes C0, DEL, C1, Unicode bidi controls, zero-width/BOM characters, and Unicode line/paragraph separators character-by-character. Flushes TTY input and drains buffered stdin before each prompt, and requires an explicit empty Enter acknowledgement if an actively displayed prompt is cancelled by its client so type-ahead `y` cannot approve a subsequent queued request.
- **Accepted limitations**:
  - An approved root child that calls `setsid()` creates a new session/process group outside the broker's PGID cancellation scope.
  - Modifying a user-writable script/file on disk between prompt display and approval is inherent to executing commands on user-writable paths.
  - Because `#![forbid(unsafe_code)]` uses `process_group(0)` rather than `pre_exec(setsid)`, an approved root child explicitly opening `/dev/tty` could interact with the operator's controlling TTY (approved commands are already root-trusted).
  - On kernels older than 6.2 with `TIOCSTI` enabled, passing a client TTY FD is subject to standard kernel `TIOCSTI` semantics.

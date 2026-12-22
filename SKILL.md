---
name: rootgate
description: >-
  Run privileged Linux commands as root from non-TTY agent environments via
  `rootgate run`. Use whenever a task requires root privileges (e.g., systemctl,
  journalctl, package management, or editing root-owned files) instead of `sudo`
  or `run0`, which require a controlling TTY or Polkit session.
disable-model-invocation: true
---

# Using `rootgate run` for Privileged Commands

`rootgate run` submits a command and your standard I/O (`stdin`, `stdout`, `stderr`) over a Unix domain socket to an operator-supervised `rootgate serve` broker. It works in non-TTY environments, supports binary-safe piped I/O, and lets the human operator approve commands manually (`[y/N]`) or grant a timed auto-approve window.

## Syntax

```bash
rootgate run [--socket <PATH>] [-D|--chdir <ABS_DIR>] -- <COMMAND> [ARGS...]
```

- **Always put `--` before `<COMMAND>`** so flags like `-l`, `-u`, or `-D` are passed to the target command rather than parsed by `rootgate`.
- **`--socket <PATH>`** (or `ROOTGATE_SOCKET` env var): defaults to `/run/rootgate/sock`.
- **`-D, --chdir <ABS_DIR>`**: defaults to your current working directory; must be an existing absolute UTF-8 directory path.

## Execution Rules to Keep in Mind

1. **No shell is invoked (`execve` directly).**
   - `rootgate run` executes `<COMMAND>` directly without `sh -c`. Shell operators (`|`, `>`, `<`, `&&`, globs) are evaluated by your local shell, not by `rootgate`.
   - Prefer direct commands over `sh -c` so the operator sees a clean, auditable command in the approval prompt.
   - To write a root-owned file, pipe from your local shell into `tee`:
     ```bash
     cat local.conf | rootgate run -- tee /etc/myservice/config.conf > /dev/null
     ```
2. **Strictly clean root environment.**
   - Client environment variables are **not** forwarded. Commands always run with a fixed environment: `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, `HOME=/root`, `USER=root`, `LOGNAME=root`, `TERM=xterm-256color`.
   - Pass explicit variables inline with `env` when needed (making them visible to the approver):
     ```bash
     rootgate run -- env DEBIAN_FRONTEND=noninteractive apt-get install -y jq
     ```
3. **Root-only target user.**
   - `rootgate run` has no `-u`/`--user` flag. To run as another system account, wrap with `runuser`:
     ```bash
     rootgate run -- runuser -u postgres -- psql -c '\l'
     ```
4. **Input constraints.**
   - `argv` and `cwd` must be valid UTF-8 without NUL bytes.
   - Limits: max 1024 args, 16 KiB per arg, 32 KiB total `argv`, 4 KiB `cwd`.
   - Avoid control/ANSI characters in arguments; the operator console escapes them and flags the command as `(sanitized)`.

## Operator Etiquette & Workflow

- **Expect manual approval waits:** When `rootgate serve` is in manual mode, `rootgate run` blocks until the operator answers `Approve? [y/N/a <dur>]`. Give commands enough time rather than timing out immediately, and avoid firing bursts of parallel privileged commands when sequential calls are clearer to review.
- **Keep commands readable and minimal:** Only elevate commands that actually require root. Never obfuscate arguments.
- **Respect denials (exit code `126`):** If the operator denies a command, do **not** blindly retry the same command. Explain what failed and ask the user how they want to proceed.

## Common Examples

```bash
# Inspect service state and logs (use --no-pager to avoid hanging)
rootgate run -- systemctl status nginx --no-pager
rootgate run -- journalctl -u nginx -n 50 --no-pager

# Test config from a specific directory and reload
rootgate run -D /etc/nginx -- nginx -t
rootgate run -- systemctl reload nginx

# Write a root-owned file cleanly via stdin pipe
printf 'net.ipv4.ip_forward=1\n' | rootgate run -- tee /etc/sysctl.d/99-forward.conf > /dev/null
rootgate run -- sysctl --system
```

## Exit Codes & Troubleshooting

| Exit Code | Meaning | What to Do |
|---|---|---|
| `0..=255` | Remote command exit code (`128 + sig` for signals) | Handle normally as the command's own result. |
| `126` | **Denied** (operator denied, auto-approve window expired, queue full, or audit log failure) | Do not retry blindly; inform the user and wait for guidance. |
| `125` | **Broker / connection / protocol error** (socket missing, connection refused, permission denied, or invalid request) | Check stderr. If the broker isn't running, ask the user to start `rootgate serve` (see below). |
| `130` / `143` | Cancelled via `SIGINT` / `SIGTERM` | Remote process group was signalled to terminate. |

### If `rootgate serve` Is Not Running

When `rootgate run` fails with exit `125` and `No such file or directory` or `Connection refused` on `/run/rootgate/sock` (or `$ROOTGATE_SOCKET`), stop and ask the user to start the broker in their own terminal:

```bash
# Manual per-command approval (Mode 2):
run0 rootgate serve --allow-uid "$(id -u)"
# or via sudo:
sudo rootgate serve

# Time-restricted auto-approve (Mode 1, reverts to manual after 15m):
run0 rootgate serve --allow-uid "$(id -u)" --auto 15m
```

Never attempt to start `rootgate serve` yourself or work around missing root privileges.

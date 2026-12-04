# Development Guide

## Environment (audited 2026-11-03)

| Item | Value |
|------|-------|
| Host | Windows 11 Home 10.0.26300, 16 CPUs, PowerShell 5.1 + Git Bash |
| Linux runtime | WSL2, Ubuntu 26.04 LTS, kernel 6.6.87.2-microsoft-standard-WSL2, 11 GiB RAM, ~199 GB free on D: |
| Python | 3.14.4 in WSL (venv at `~/.venvs/sentinel`, no system pip); 3.14.6 on Windows (not used for runtime) |
| Node.js / npm | v24.11.0 on Windows (dashboard build); not installed in WSL |
| Compilers | gcc 15.2 in WSL; CMake not installed |
| Git | 2.55 (Windows) |
| Docker | `docker-desktop` WSL distro present, stopped (not used) |
| Kernel interfaces | procfs ✔, inotify ✔, `/proc/net/*` ✔, BTF (`/sys/kernel/btf/vmlinux`) ✔, `/sys/bus/usb` ✘, `unprivileged_bpf_disabled=2` |
| User | uid 1000, member of `sudo` (Sentinel never uses sudo) |

### WSL2 limitations that affect Sentinel
- **No USB bus.** The USB collector reports `unavailable`. Live USB needs `usbipd-win` (a system-level install that needs approval) or native Linux.
- **eBPF.** BTF is present, but loading programs needs root and `unprivileged_bpf_disabled=2`. Deferred to Milestone 2.
- **fanotify** needs CAP_SYS_ADMIN, so file events have no PID.
- **DrvFs (`/mnt/d`)** is slow, and SQLite locking/WAL is unreliable on it. The venv and database therefore live on the Linux filesystem.
- **Git autocrlf.** `.gitattributes` forces LF so shell scripts run in WSL.

## Setup

```bash
# inside WSL
python3 -m venv ~/.venvs/sentinel
~/.venvs/sentinel/bin/pip install -r /mnt/d/skills/Sentinel/requirements-dev.txt
```
```powershell
# Windows, for the dashboard
cd D:\skills\Sentinel\dashboard; npm install; npm run build
```
Dashboard development server (hot reload, proxies `/api` to 127.0.0.1:8765): `npm run dev`.

Calling WSL from Git Bash: prefix with `MSYS_NO_PATHCONV=1` so `/mnt/...` paths are not rewritten.

## Conventions
- **Layering.** Collectors → normalize → fabric → context → detection → incidents → policy. A layer imports only from
  layers below it. Collectors never classify maliciousness, and rules never touch collectors.
- **Evidence first.** Every relationship and detection states its basis (`observed` / `inferred` / `temporal`). Nothing is ever fabricated.
- **Type hints everywhere**, pydantic for external input (config, events, API bodies).
- **Configuration.** Thresholds and lists live in `sentinel/config.py` (validated, `extra="forbid"`) and are overridable in YAML.
- **Logging.** Use `logging.getLogger("sentinel.<component>")`. The CLI emits JSON-structured lines.
- **Safety.** Audit mode is the default. Anything destructive requires explicit config and has guards plus a test.
- **Commits.** Conventional prefixes (`feat:`, `fix:`, `test:`, `docs:`, `chore:`). Each commit is a verified, logically grouped change.
- **Never commit** `.env`, venvs, databases, `node_modules`, `dashboard/dist` (see `.gitignore`).

## Adding a detection rule
1. Subclass `sentinel.detection.base.Rule`. Set `rule_id`, `title`, `severity` and `triggers`.
2. Implement `evaluate(event, ctx)`. Query the context (`ctx.ancestry`, `ctx.recent`, …) and return a `Detection`
   with its `event_ids`, `indicators` and `links` (one per reasoning step, with an honest confidence).
3. Add the rule to `BUILTIN_RULES`. Add positive **and negative** tests to `tests/test_detection.py`.

## Adding a consumer ("security module")
```python
runtime.fabric.subscribe("my-module", handler, categories=[EventCategory.NETWORK], stage=40)
```
The module gets the same events as every other consumer and needs no new collector (R-22).

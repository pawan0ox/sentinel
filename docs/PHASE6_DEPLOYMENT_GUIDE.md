# Install and run Sentinel locally

Use an ordinary Linux account and a local filesystem for the private state. Obtain the approved source directory from the owner and verify the candidate manifest from that directory. The reference build uses Python 3.14 and Node.js 24. The installer checks for Python 3.12 and Node 20 or newer. Compatibility with other versions depends on the pinned dependencies and available wheels. It applies the existing application requirements, the Phase 6 transitive constraints and the frontend package lock to the selected environment and source build directory.

```bash
cd /mnt/d/skills/Sentinel
sha256sum -c scripts/native_validation/phase6_local_candidate_20261203.sha256
bash scripts/phase6/install.sh
sentinel_python="$HOME/.venvs/sentinel-local/bin/python"
state_dir="$HOME/.local/share/sentinel-local"
"$sentinel_python" -m sentinel.local --data-dir "$state_dir" create audit-viewer viewer
"$sentinel_python" -m sentinel.local --data-dir "$state_dir" serve
```

Open `http://127.0.0.1:8765/` on the same machine. Enter the generated credential in the local sign-in form and open **Runtime health**. Stop the foreground launcher with Ctrl+C and inspect its shutdown message. Restart with the same `serve` command to recover the existing SQLite store and operator registry. Use a new private state directory for an independent experiment.

To use another Python interpreter or environment, set `SENTINEL_PYTHON` or `SENTINEL_VENV` for the install command and use that environment's Python for subsequent commands. Supply `--port 8766` if the default port is occupied. A non-loopback address, missing credential registry, unsafe file permissions, symlink data files, missing build, or concurrent use of the same state directory prevents startup. Move to a new private directory or correct the reported environment problem. Do not relax filesystem permissions to enable service. The launcher does not install or enable a system service.

| Profile | Scope |
| --- | --- |
| Default | Existing Sentinel rules and audit default, with the legacy launcher and compatibility API |
| Phase 4 contextual pilot | Opt-in contextual hypotheses in audit mode |
| Phase 5 evidence-aware pilot | Contextual audit policy and the original capability-token simulation endpoint |
| Phase 6 managed local | Contextual audit policy, bound operator credentials, redacted reads and a loopback-only operator console |

The managed launcher supplies the private database path regardless of the configured storage path. It supports an explicit audit configuration with `serve --config /path/to/settings.yaml`. Use `config/phase6-local.yaml` for the reference pilot and synthetic demo. Legacy launchers keep their existing behaviour. Do not point a browser or reverse proxy at a remote deployment of this API without a separate deployment security design.

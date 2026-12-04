# Phase 4 development checkpoint

The owner reported accepted Phase 3 commit `47020e0db92677eac4e42250c471d92d58ce6868` and the isolated Phase 4 branch. The pre-change snapshot preserves the operational replay baseline, independent of branch availability. The accepted Phase 3 manifest and native experimental records remain historical.

Phase 4 implements six contextual hypotheses in an opt-in, audit-only profile and preserves the seven-rule default. The corrective native smoke passed all 14 gates under independent evidence review. The [architecture audit](PHASE4_DETECTION_ARCHITECTURE.md), [identity and scoring contract](PHASE4_CONTEXT_AND_SCORING_CONTRACT.md) and [evaluation](PHASE4_DETECTION_EVALUATION_REPORT.md) describe the behaviour, controlled results and coverage limits. [Final acceptance](PHASE4_FINAL_ACCEPTANCE_REPORT.md)

## Dashboard demonstrations

Choose one backend per session. To see all six modeled hypotheses, start the fixture demo in one terminal. It uses a fresh SQLite directory and a read-only local API on port 8765. It replays synthetic receipts.

```bash
cd /mnt/d/skills/Sentinel
session=$(mktemp -d /tmp/sentinel-phase4-demo-XXXXXX)
"$HOME/.venvs/sentinel/bin/python" -B scripts/phase4/demo.py --out "$session/records" --serve
```

For live collector status and qualifying live events instead, start the existing contextual profile with a session-local database. Stop the fixture backend first if it is using port 8765. The environment command leaves incident mutation disabled.

```bash
cd /mnt/d/skills/Sentinel
live=$(mktemp -d /tmp/sentinel-phase4-live-XXXXXX)
py="$HOME/.venvs/sentinel/bin/python"
"$py" -B - "$live" <<'PY'
from pathlib import Path
import sys
import yaml

session = Path(sys.argv[1])
with Path("config/phase4-lab.yaml").open() as stream:
    cfg = yaml.safe_load(stream)
assert cfg["detection"]["behaviour"]["enabled"] and cfg["policy"]["enforcement"]["mode"] == "audit"
cfg["storage"]["path"] = str(session / "live.db")
with (session / "live.yaml").open("x") as stream:
    yaml.safe_dump(cfg, stream)
PY
env -u SENTINEL_API_TOKEN "$py" -B -m sentinel --config "$live/live.yaml" run
```

In a second terminal, start Vite with Linux dependencies. The fresh scratch copy preserves the repository's dependency directory.

```bash
cd /mnt/d/skills/Sentinel
ui=$(mktemp -d /tmp/sentinel-phase4-ui-XXXXXX)
cp -p dashboard/{package.json,package-lock.json,index.html,vite.config.js} "$ui/"
cp -r dashboard/src "$ui/"
npm --prefix "$ui" ci
npm --prefix "$ui" run dev -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173/#/incidents`, choose an incident and expand **Behaviour evidence**. For a live session, use **Overview** to inspect collector status and **Events** to inspect observed receipts. Incidents require qualifying evidence and a quiet live session can have an empty incident list. On WSL2 the connector namespace check may select procfs fallback. Stop both terminals with Ctrl+C. Treat modeled file, socket and USB linkage in the fixture demo as synthetic.

## Integrity and owner actions

The verified pre-change backup is `/mnt/d/skills/Sentinel_backups/Phase4_PreChange_20261203T033929993652Z`, with 82 entries and inventory SHA-256 `d014f24915b6e3a53dd5db657512ea87af4ecdaa9c18e2da8f7a4feed0183e6f`. It includes the pre-change Phase 3 runtime package. The new Phase 4 manifest and its independently computed digest, the changed and introduced path lists, and verification outcomes are recorded in the [candidate record](../benchmark-results/phase4-context-20261203/CANDIDATE.md). The [intended release allowlist](../benchmark-results/phase4-context-20261203/release-paths.txt) contains literal paths for owner review.

The [corrective smoke](PHASE4_NATIVE_SMOKE_CORRECTIVE_RUNBOOK.md) passed independently. It demonstrated the exact SEN-103 relationship, two newly persisted owned loopback endpoints and clean shutdown. The owner reviews the [merged allowlist](../benchmark-results/phase4-final-acceptance-20261203/release-paths.txt) before committing. Phase 5 scope, its evidence and privacy safeguards, and live attribution objectives need team approval before implementation.

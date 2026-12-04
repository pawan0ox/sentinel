#!/usr/bin/env bash
# Phase 3D.5 controlled native comparison (Kali). Offline preparation + native concurrent workloads; no git.
#
#   bash phase3d5_native_comparison.sh            # defaults below; override with environment variables
#
# Configurations (isolated source trees, never the working repository's collector):
#   A  original 3D.4 lock layout  (comparison snapshot v2)   instrumentation on
#   B  revised split-lock layout  (Batch 2)                  instrumentation on
#   C  revised split-lock layout                             instrumentation off
#   D  original 3D.4 lock layout                             instrumentation off   (INCLUDE_D=1, default on)
# Primary architectural comparison: A vs B. Instrumentation overhead: B vs C (and A vs D).
# Workload per run (verified harness CLI): concurrent --batches 5 --life 0.005 --interval 0.5 --modes events hybrid
#   --seed 20261125 (batch sizes 10/50/100 are fixed in the harness).
# The script never declares an architectural improvement; acceptance.json reports whether the experiment ran as
# planned. Failed runs are recorded and NOT retried.
set -euo pipefail
SRC=${SRC:-/media/sf_Sentinel}
REPO=${REPO:-/home/kali/Sentinel}
RUNS=${RUNS:-3}
INCLUDE_D=${INCLUDE_D:-1}
RUN_TESTS=${RUN_TESTS:-1}
EXPORT_DIR=${EXPORT_DIR:-}                  # optional owner-created writable directory (never created here)
HARNESS_REL=${HARNESS_REL:-scripts/native_validation/phase3d2_harness.py}
EXPECT_KERNEL=${EXPECT_KERNEL:-6.16.8+kali-amd64}
EXPECT_PY=${EXPECT_PY:-3.14.7}
EXPECT_CPUS=${EXPECT_CPUS:-2}
EXPECT_MEM_GIB=${EXPECT_MEM_GIB:-4.8}
PY=${PY:-/usr/bin/python3}
MANIFEST_REL=scripts/native_validation/phase3d5_batch2_manifest.sha256
SNAP_REL=scripts/native_validation/phase3d5_baseline/process_events_instrumentation_only_v2.py
WORKLOAD=(concurrent --batches 5 --life 0.005 --interval 0.5 --gap 1.0 --modes events hybrid --seed 20261125)
die() { echo "CRITICAL: $*" >&2; exit 1; }

[ -f "$SRC/$MANIFEST_REL" ] || die "manifest missing: $SRC/$MANIFEST_REL"
[ -d "$REPO/benchmark-results" ] || die "repository or benchmark-results missing: $REPO"
EXP="$REPO/benchmark-results/phase3d5-native-comparison-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir "$EXP" || die "cannot create unique $EXP"
mkdir -p "$EXP/logs" "$EXP/runs" "$EXP/backup"
LOG="$EXP/logs/orchestration.log"
exec > >(tee -a "$LOG") 2>&1
echo "experiment: $EXP"
mapfile -t FILES < <(awk '{print $2}' "$SRC/$MANIFEST_REL" | sed 's/^\*//')

# 1-2. shared source verification
(cd "$SRC" && sha256sum -c --quiet "$MANIFEST_REL") || die "shared source does not match its manifest"
cp "$SRC/$MANIFEST_REL" "$EXP/source_manifest.sha256"
echo "[1-2] shared source verified (${#FILES[@]} files)"

# 3. backup of native files that will be replaced
: > "$EXP/backup.sha256"
for f in "${FILES[@]}"; do
  if [ -f "$REPO/$f" ]; then
    install -D -m 0644 "$REPO/$f" "$EXP/backup/$f"
    (cd "$EXP/backup" && sha256sum "$f") >> "$EXP/backup.sha256"
    cmp -s "$REPO/$f" "$EXP/backup/$f" || die "backup mismatch: $f"
  else
    echo "absent-before  $f" >> "$EXP/backup.sha256"
  fi
done
echo "[3] native backups verified"

# 4. historical artifacts: hash everything under benchmark-results except this experiment
hash_hist() { (cd "$REPO/benchmark-results" && find . -path "./$(basename "$EXP")" -prune -o -type f -print0 \
  | sort -z | xargs -0 -r sha256sum); }
hash_hist > "$EXP/historical.before.sha256"
echo "[4] historical artifacts hashed ($(wc -l < "$EXP/historical.before.sha256") files)"

# 5. transfer + verification
for f in "${FILES[@]}"; do install -D -m 0644 "$SRC/$f" "$REPO/$f"; done
(cd "$REPO" && sha256sum -c --quiet "$EXP/source_manifest.sha256") || die "installed files do not match manifest"
echo "[5] sources installed and verified"

# 6. environment verification (recorded; deviations make the experiment non-comparable, they do not abort)
KERNEL=$(uname -r); PYV=$("$PY" -c 'import platform; print(platform.python_version())'); CPUS=$(nproc)
MEM_GIB=$(awk '/MemTotal/ {printf "%.2f", $2/1048576}' /proc/meminfo)
ENV_OK=true
[ "$KERNEL" = "$EXPECT_KERNEL" ] || ENV_OK=false
[ "$PYV" = "$EXPECT_PY" ] || ENV_OK=false
[ "$CPUS" = "$EXPECT_CPUS" ] || ENV_OK=false
awk -v m="$MEM_GIB" -v e="$EXPECT_MEM_GIB" 'BEGIN{exit !(m>=e-0.3 && m<=e+0.3)}' || ENV_OK=false
printf '{"kernel":"%s","python":"%s","python_path":"%s","cpus":%s,"mem_gib":%s,"matches_expected":%s,"expected":{"kernel":"%s","python":"%s","cpus":%s,"mem_gib":%s,"mem_tolerance_gib":0.3}}\n' \
  "$KERNEL" "$PYV" "$PY" "$CPUS" "$MEM_GIB" "$ENV_OK" "$EXPECT_KERNEL" "$EXPECT_PY" "$EXPECT_CPUS" "$EXPECT_MEM_GIB" \
  > "$EXP/environment.json"
echo "[6] environment: kernel=$KERNEL python=$PYV cpus=$CPUS mem=${MEM_GIB}GiB matches_expected=$ENV_OK"

# 7. isolated configuration trees (copies of the verified repository; A additionally gets the snapshot)
mktree() {  # $1 = tree dir
  mkdir -p "$1"
  (cd "$REPO" && tar --exclude=./benchmark-results --exclude=./.git --exclude=./.venv --exclude='*/__pycache__' \
     --exclude=./.pytest_cache -cf - .) | (cd "$1" && tar -xf -)
}
mktree "$EXP/trees/revised"
mktree "$EXP/trees/original_layout"
install -m 0644 "$REPO/$SNAP_REL" "$EXP/trees/original_layout/sentinel/collectors/process_events.py"
for t in revised original_layout; do
  (cd "$EXP/trees/$t" && sha256sum sentinel/collectors/*.py scripts/native_validation/*.py) > "$EXP/trees/$t.sha256"
done
echo "[7] isolated trees prepared"

# 8. binding verification per tree: collector module, perf module and harness binding resolve inside the tree
verify_tree() {  # $1 tree, $2 expected architecture
  "$PY" - "$1" "$2" "$HARNESS_REL" <<'EOF'
import importlib.util, os, sys
tree, arch, hrel = os.path.realpath(sys.argv[1]), sys.argv[2], sys.argv[3]
sys.path.insert(0, tree); sys.path.insert(0, os.path.join(tree, "scripts")); sys.path.insert(0, os.path.dirname(os.path.join(tree, hrel)))
import sentinel.collectors.process_events as pe, sentinel.collectors.perf_stats as ps
spec = importlib.util.spec_from_file_location("harness_under_test", os.path.join(tree, hrel))
h = importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
for m in (pe, ps, h.pe_mod):
    assert os.path.realpath(m.__file__).startswith(tree + os.sep), m.__file__
assert h.ProcessEventCollector is pe.ProcessEventCollector, "harness bound to a different collector class"
assert getattr(pe, "PERF_ARCHITECTURE", None) == arch, (getattr(pe, "PERF_ARCHITECTURE", None), arch)
assert pe.ProcessEventCollector(instrument=False)._perf is None and pe.ProcessEventCollector()._perf is not None
print(f"  {os.path.basename(tree)}: {os.path.relpath(pe.__file__, tree)} arch={arch} instrumentation on/off selectable")
EOF
}
verify_tree "$EXP/trees/revised" 3d5-split-queue-lock || die "revised tree binding verification failed"
verify_tree "$EXP/trees/original_layout" 3d4-single-lock || die "original-layout tree binding verification failed"
echo "[8] binding verified"

# 9. full native regression suite, once, revised implementation (working repository)
TESTS_RC=null
if [ "$RUN_TESTS" = 1 ]; then
  # 9a. Phase 3D.5 S4 recovery: targeted, subprocess-isolated S4 correctness/stress/timeout tests first (the first
  # native run failed here; see plan doc section 23). Load average is recorded; a failure stops the batch.
  cat /proc/loadavg > "$EXP/logs/loadavg_before_tests.txt"
  set +e; (cd "$REPO" && "$PY" -m pytest -q -rs -p no:cacheprovider tests/test_process_events_perf.py -k s4) \
    > "$EXP/logs/s4_targeted.log" 2>&1; S4_RC=$?; set -e
  tail -n 3 "$EXP/logs/s4_targeted.log"
  [ "$S4_RC" = 0 ] || die "targeted S4 verification failed (log preserved: $EXP/logs/s4_targeted.log)"
  echo "[9a] targeted S4 verification passed"
  set +e; (cd "$REPO" && "$PY" -m pytest -q -rs) > "$EXP/logs/pytest.log" 2>&1; TESTS_RC=$?; set -e
  tail -n 3 "$EXP/logs/pytest.log"
  [ "$TESTS_RC" = 0 ] || die "native regression suite failed (log preserved: $EXP/logs/pytest.log)"
fi
echo "[9] regression suite rc=$TESTS_RC"

# 10. native preflight (CN_PROC namespace self-test) in the revised tree; never bypassed
set +e
(cd "$EXP/trees/revised" && "$PY" "$HARNESS_REL" preflight --out-root "$EXP/preflight") > "$EXP/logs/preflight.log" 2>&1
PRE_RC=$?
set -e
cat "$EXP/logs/preflight.log" | head -n 8
[ "$PRE_RC" = 0 ] || die "preflight: not a native CN_PROC candidate (rc=$PRE_RC); nothing was run"
echo "[10] native preflight passed"

# 11. counterbalanced sequence (Latin-square rotation: each repetition starts with a different configuration;
#     fixed in advance and recorded before any run)
CONFIGS=(A B C); [ "$INCLUDE_D" = 1 ] && CONFIGS=(A B D C)
SEQ=()
n=${#CONFIGS[@]}
for ((r = 0; r < RUNS; r++)); do
  for ((i = 0; i < n; i++)); do
    j=$(((i + r) % n))
    SEQ+=("${CONFIGS[$j]}:$((r + 1))")
  done
done
printf '%s\n' "${SEQ[@]}" > "$EXP/sequence.txt"
echo "[11] sequence: ${SEQ[*]}"
: > "$EXP/runs.tsv"
idx=0
for item in "${SEQ[@]}"; do
  cfg=${item%%:*}; rep=${item##*:}; idx=$((idx + 1))
  case $cfg in A) tree=original_layout; instr=on;; B) tree=revised; instr=on;;
               C) tree=revised; instr=off;; D) tree=original_layout; instr=off;; esac
  out="runs/$(printf %02d $idx)_${cfg}_r${rep}"
  load=$(cut -d' ' -f1-3 /proc/loadavg)
  mem=$(awk '/MemAvailable/ {a=$2} /SwapTotal/ {t=$2} /SwapFree/ {f=$2} END {print a" "t-f}' /proc/meminfo)
  echo "== run $idx: config $cfg rep $rep tree=$tree instrumentation=$instr load=[$load] memavail_kb/swapused_kb=[$mem]"
  set +e
  (cd "$EXP/trees/$tree" && "$PY" "$HARNESS_REL" "${WORKLOAD[@]}" --collector-instrumentation "$instr" \
     --revision "phase3d5-config-$cfg" --out-root "$EXP/$out") > "$EXP/logs/run_$(printf %02d $idx)_$cfg.log" 2>&1
  rc=$?
  set -e
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$idx" "$cfg" "$rep" "$out" "$rc" "$load" "$mem" >> "$EXP/runs.tsv"
  echo "   rc=$rc"
done

# 12. historical artifacts unchanged
hash_hist > "$EXP/historical.after.sha256"
HIST_OK=false; cmp -s "$EXP/historical.before.sha256" "$EXP/historical.after.sha256" && HIST_OK=true
echo "[12] historical artifacts unchanged: $HIST_OK"

# 13-16. plan.json, aggregation, acceptance
"$PY" - "$EXP" "$HIST_OK" "$ENV_OK" "$TESTS_RC" "$PRE_RC" <<'EOF'
import json, sys
from pathlib import Path
exp, hist, env, trc, prc = Path(sys.argv[1]), sys.argv[2] == "true", sys.argv[3] == "true", sys.argv[4], sys.argv[5]
runs = []
for line in (exp / "runs.tsv").read_text().splitlines():
    i, cfg, rep, out, rc, load, mem = line.split("\t")
    avail, swap = (mem.split() + [None, None])[:2]
    runs.append({"index": int(i), "config": cfg, "rep": int(rep), "out_root": out, "rc": int(rc), "executed": True,
                 "resources_before": {"loadavg": load, "mem_available_kb": avail, "swap_used_kb": swap}})
pre = {"historical_inputs_unchanged": hist, "environment_matches_expected": env,
       "environment": json.loads((exp / "environment.json").read_text()),
       "regression_suite_rc": None if trc == "null" else int(trc), "preflight_rc": int(prc),
       "sequence": (exp / "sequence.txt").read_text().split()}
(exp / "plan.json").write_text(json.dumps({"runs": runs, "preconditions": pre}, indent=1))
EOF
set +e
"$PY" "$REPO/scripts/native_validation/phase3d5_native_aggregate.py" --exp "$EXP"
AGG_RC=$?
set -e

# optional evidence export (owner-provided writable destination; Kali copies are kept)
if [ -n "$EXPORT_DIR" ]; then
  if [ -d "$EXPORT_DIR" ] && [ -w "$EXPORT_DIR" ]; then
    DEST="$EXPORT_DIR/$(basename "$EXP")"
    mkdir "$DEST" || die "export destination exists: $DEST"
    (cd "$EXP" && tar -cf - .) | (cd "$DEST" && tar -xf -)
    # manifest of the exported copy (relative path, size, SHA-256); every file is compared with the Kali original,
    # except the orchestration log, which is still being written at export time (copy is a prefix of the original)
    (cd "$DEST" && find . -type f -print0 | sort -z | while IFS= read -r -d '' f; do
       printf '%s\t%s\t%s\n' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"; done) > "$EXP/EXPORT_MANIFEST.tsv"
    cp "$EXP/EXPORT_MANIFEST.tsv" "$DEST/EXPORT_MANIFEST.tsv"
    while IFS=$'\t' read -r f s h; do
      [ "$f" = ./logs/orchestration.log ] && continue
      cmp -s "$EXP/$f" "$DEST/$f" || die "export verification failed: $f"
    done < "$EXP/EXPORT_MANIFEST.tsv"
    echo "evidence exported and verified: $DEST"
  else
    echo "EXPORT_DIR '$EXPORT_DIR' missing or not writable: export skipped (evidence remains in $EXP)"
  fi
fi

echo
cat "$EXP/acceptance.json" 2>/dev/null || true
echo "report: $EXP/AGGREGATE.md"
[ "$AGG_RC" = 0 ] && echo "PHASE 3D.5 NATIVE COMPARISON: EXPERIMENT COMPLETE (no architectural conclusion drawn)" \
  || { echo "PHASE 3D.5 NATIVE COMPARISON: INCOMPLETE OR INVALID (see acceptance.json)"; exit 1; }

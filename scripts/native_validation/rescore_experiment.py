"""Phase 3D.4F offline rescoring of a saved phase3d2 experiment directory (read-only on the input).

    python scripts/native_validation/rescore_experiment.py <experiment_dir> [--out-root DIR] [--slack-ms 5000]

Reads raw_runs.json (+ config.json, diagnostics.json, summary.json if present), never writes into the input
directory, and writes <out-root>/rescore-<input name>-<methodology>-<utc>/ with:
  rescore.json   methodology version, source experiment, source file hashes, ORIGINAL summary (verbatim),
                 corrected evaluation per run, interpreted diagnostics, data limitations.
Expected exe/ppid targets come only from independent records or caller-supplied values (see
resolve_ground_truth); they are never inferred from the observations being scored.
Historical artifacts (schema 1) have no t_receipt_ns: matching then uses (pid, starttime) identity and, for unknown
starttime, PID uniqueness only; latency is NOT reconstructed (reported unavailable), corrected timestamps are never
fabricated.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_eval as be  # noqa: E402


def _load(p: Path):
    return json.loads(p.read_text()) if p.exists() else None


def kernel_mode(mode: str | None) -> str | None:
    """Event collector present in the run? polling -> disabled; events/hybrid -> enabled; otherwise unknown."""
    return {"polling": "disabled", "events": "enabled", "hybrid": "enabled"}.get(mode)


def original_kernel(summary, rep, mode) -> list | None:
    """ORIGINAL reported kernel aggregates for this run (verbatim, labelled; not recomputed)."""
    if not isinstance(summary, list):
        return None
    rows = [{k: v for k, v in row.items() if k.startswith("kernel_") or k in ("rep", "mode", "lifetime", "batch")}
            for row in summary if row.get("mode") == mode and row.get("rep") == rep]
    return [dict(row, provenance="original_reported_not_recomputed") for row in rows] or None


def resolve_ground_truth(src: Path, config: dict, env: dict, workload: dict, children: list[dict],
                         caller_sleeper: str | None = None, caller_harness_pid: int | None = None) -> dict:
    """Independent ground truth only (never from the observations being scored). Sources, in the order checked:
    sleeper: workload.json (recorded at generation) | config.json 'sleeper' | caller-supplied --sleeper |
             caller-supplied --original-dir (+ workload generation rule <dir>/snb_proc).
    harness pid: workload.json | env.json | caller-supplied | children's gt_ppid (harness /proc reads, one value).
    Disagreeing sources -> value None and a conflict entry (dependent metrics unavailable)."""
    def pick(name, cands):
        vals = {v for _, v in cands if v is not None}
        srcs = [(k, v) for k, v in cands if v is not None]
        if not vals:
            return None, {"value": None, "sources": [], "status": "unavailable"}
        if len(vals) > 1:
            return None, {"value": None, "sources": srcs, "status": "conflict"}
        return vals.pop(), {"value": srcs[0][1], "sources": srcs,
                            "status": "caller_supplied" if all(k.startswith("caller") for k, _ in srcs)
                            else "recorded"}
    sl_c = [("workload.json", workload.get("sleeper")), ("config.json", config.get("sleeper")),
            ("caller --sleeper", caller_sleeper)]
    if config.get("original_dir"):
        sl_c.append(("caller --original-dir + workload rule", str(Path(config["original_dir"]) / be.COMM)))
    gt_pp = {c.get("gt_ppid") for c in children if c.get("gt_ppid") is not None}
    hp_c = [("workload.json", workload.get("harness_pid")), ("env.json", env.get("harness_pid")),
            ("caller --harness-pid", caller_harness_pid),
            ("children gt_ppid", gt_pp.pop() if len(gt_pp) == 1 else None)]
    sleeper, s_info = pick("sleeper", sl_c)
    hpid, h_info = pick("harness_pid", hp_c)
    return {"sleeper": sleeper, "harness_pid": hpid, "provenance": {"sleeper": s_info, "harness_pid": h_info,
            "comm": {"value": be.COMM, "status": "workload generation constant"},
            "starttime/ppid": "per-child harness /proc reads (gt_starttime, gt_ppid); missing values unavailable"}}


def rescore(src: Path, out_root: Path, slack_ns: int = be.DEFAULT_DRAIN_SLACK_NS, *, sleeper: str | None = None,
            harness_pid: int | None = None, original_dir: str | None = None) -> Path:
    src = src.resolve()
    raw = _load(src / "raw_runs.json")
    if raw is None:
        raise SystemExit(f"no raw_runs.json in {src}")
    runs = raw if isinstance(raw, list) else [raw]
    config = dict(_load(src / "config.json") or {})
    if original_dir:
        config["original_dir"] = original_dir
    diags = _load(src / "diagnostics.json")
    env = _load(src / "env.json") or {}
    workload = _load(src / "workload.json") or {}
    schema = config.get("output_schema_version", 1)
    limitations = ["rescoring re-evaluates recorded observations; it is not a reproduction of the experiment"]
    if schema < 2:
        limitations.append("schema 1: no per-observation receipt time (t_ns is the poll START); latency not "
                           "reconstructable; unknown-starttime matches are pid_only_untimed")
    orig_summary = _load(src / "summary.json")
    results = []
    for r in runs:
        ch = r.get("children") or []
        gt = resolve_ground_truth(src, config, env, workload, ch, sleeper, harness_pid)
        for k in ("sleeper", "harness_pid"):
            if gt[k] is None:
                limitations.append(f"{k} ground truth {gt['provenance'][k]['status']}: dependent correctness "
                                   "metrics (exe/cmdline or ppid fallback, full_metadata) reported unavailable")
        if any(c.get("gt_starttime") is None for c in ch):
            limitations.append("some children lack ground-truth starttime: their matches are conditional at best")
        group = "lifetime" if any("lifetime" in c and c.get("batch") is None for c in ch) else "batch"
        kmode = kernel_mode(r.get("mode"))
        kev = r.get("kernel_events_for_children")          # absent (historical concurrent) / None -> no evidence
        ev = be.evaluate(ch, r.get("observations") or [], sleeper=gt["sleeper"], harness_pid=gt["harness_pid"],
                         group_key=group, kernel_events=kev, slack_ns=slack_ns,
                         ground_truth_sources=gt["provenance"], kernel_mode=kmode)
        if ev["kernel_evidence"] == "unavailable":
            limitations.append("kernel notification records absent from raw runs (e.g. historical concurrent "
                               "artifacts): kernel capture not recomputed (null); original aggregates preserved")
        results.append({"rep": r.get("rep"), "mode": r.get("mode"), "group_key": group,
                        "kernel_evidence": ev["kernel_evidence"],
                        "original_kernel_aggregate": original_kernel(orig_summary, r.get("rep"), r.get("mode")),
                        "match_counts": ev["match_counts"], "kernel_match_counts": ev["kernel_match_counts"],
                        "ground_truth_sources": gt["provenance"], "summary": ev["summary"],
                        "per_child": ev["per_child"]})
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = out_root.resolve() / f"rescore-{src.name}-{be.METHODOLOGY_VERSION}-{stamp}"
    if out == src or src in out.parents:
        raise SystemExit("refusing to write inside the source experiment")
    out.mkdir(parents=True, exist_ok=False)
    doc = {"methodology_version": be.METHODOLOGY_VERSION, "output_schema_version": be.OUTPUT_SCHEMA_VERSION,
           "evaluation_methodology_version": be.METHODOLOGY_VERSION,
           "source_methodology_version": config.get("methodology_version", "pre-3d4f (original phase3d2)"),
           "source_experiment": str(src), "source_schema_version": schema,
           "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                             for p in sorted(src.glob("*.json"))},
           "original_summary": orig_summary,
           "rescored": results,
           "diagnostics_interpreted": [be.interpret_diagnostics(d) for d in diags]
           if isinstance(diags, list) else be.interpret_diagnostics(diags),
           "limitations": sorted(set(limitations))}
    (out / "rescore.json").write_text(json.dumps(doc, indent=1, default=str))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("experiment_dir", type=Path)
    ap.add_argument("--out-root", type=Path, default=Path("benchmark-results/rescored"))
    ap.add_argument("--slack-ms", type=float, default=be.DEFAULT_DRAIN_SLACK_NS / 1e6)
    ap.add_argument("--sleeper", help="caller-supplied expected executable path (labelled caller_supplied)")
    ap.add_argument("--harness-pid", type=int, help="caller-supplied harness pid (labelled caller_supplied)")
    ap.add_argument("--original-dir", help="caller-supplied original absolute experiment path (sleeper = <dir>/snb_proc)")
    a = ap.parse_args(argv)
    out = rescore(a.experiment_dir, a.out_root, int(a.slack_ms * 1e6), sleeper=a.sleeper, harness_pid=a.harness_pid,
                  original_dir=a.original_dir)
    print(f"rescored -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

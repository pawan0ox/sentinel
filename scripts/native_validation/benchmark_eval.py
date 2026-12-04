"""Phase 3D.4F benchmark evaluation (pure functions; no collectors, no /proc, no I/O).

Used by phase3d2_harness.py (live) and rescore_experiment.py (offline). METHODOLOGY_VERSION identifies the scoring
rules; OUTPUT_SCHEMA_VERSION the serialized layout. 3d4f.2 / schema 3 (final audit): conditional vs exact matching
split, timing contradictions, kernel-event single attribution, empty-cmdline uncertainty, independent ground truth,
legacy predicate exactly as the original (verified against the backed-up harness).
3d4f.3 / schema 4: kernel capture is computed only from recorded notifications (kernel_evidence_status);
unavailable / not_applicable / unknown evidence gives null numerators instead of zero; the harness now also records
kernel notifications in concurrent raw runs (None when the event collector is disabled).

Timestamps (integers, ns, time.monotonic_ns() = CLOCK_MONOTONIC unless stated):
  t_spawn_ns before Popen (request) | t_popen_return_ns after Popen (completion; the child may already run)
  t_reap_ns after wait() | t_poll_start_ns (= legacy t_ns) before a poll cycle
  t_receipt_ns after the collector's poll() returned: when the HARNESS held the observation (batch granularity),
               not the collector's internal detection instant
  kernel event tuple (type, pid, parent, kernel_ts, harness_receipt_ns, is_thread): kernel_ts is recorded but NOT
               used for attribution (clock relationship not verified in this methodology); harness_receipt_ns is.
  starttime: clock ticks since boot, identity equality only.

Observation matching decision table (classify_observation; each observation -> at most one child):
  obs starttime known, exactly one same-pid child with that gt starttime:
      receipt known and < that child's spawn request -> timing_contradiction (not attributed)
      otherwise -> exact (identity decides; receipt after reap + slack is counted as exact_late_receipt)
  obs starttime known, >1 children with that (pid, starttime) -> ambiguous (tick-granularity collision)
  obs starttime known, no equal gt; all same-pid children have known gt -> known_mismatch (no PID fallback)
  obs starttime known, no equal gt; some children lack gt -> PID fallback over THOSE children only (below)
  obs starttime unknown -> PID fallback over all same-pid children:
      receipt known: exactly one child with receipt in [spawn request, reap + slack] -> pid_conditional;
                     several -> ambiguous; none -> outside_window
      receipt unknown (schema 1): exactly one generated child with that pid -> pid_only_untimed; else ambiguous
  "pid uniqueness" is among GENERATED children only; it does not prove the observation is that process.
Attributed = exact + pid_conditional + pid_only_untimed; capture is also reported exact-only.
Lifecycle: creation (proc.exec, no exec_transition) | transition (never a duplicate creation) | exit.

Metadata (first exact creation, else first conditional one): field_status present / empty_uncertain (cmdline "",
which production also produces for some failed reads; no per-observation provenance) / unavailable (None) /
not_recorded. Availability value = present / matched creations (None if any not_recorded). Correctness only where
the field is present AND independent ground truth exists (name: workload comm; exe/cmdline: sleeper path from
workload records or caller; ppid: child record gt_ppid, else harness pid from environment; starttime: child record).
Historical keys (previous_image, fork_parent_pid, loss_during_lifetime) are never read. full_metadata and
legacy_full_metadata use the ORIGINAL predicate unchanged; legacy_* also use the original selection.
Percentiles: nearest-rank; negative latencies kept and counted.
"""
from __future__ import annotations

import math
from typing import Any

METHODOLOGY_VERSION = "3d4f.3"
OUTPUT_SCHEMA_VERSION = 4
DEFAULT_DRAIN_SLACK_NS = 5_000_000_000
COMM = "snb_proc"
MATCH_CLASSES = ("exact", "pid_conditional", "pid_only_untimed", "ambiguous", "known_mismatch", "outside_window",
                 "timing_contradiction")
ATTRIBUTED = ("exact", "pid_conditional", "pid_only_untimed")
AVAIL_FIELDS = ("starttime", "name", "exe", "ppid", "ruid", "euid", "rgid", "egid", "cmdline")


def percentiles(values: list[float]) -> dict[str, Any]:
    v = sorted(x for x in values if x is not None)
    n = len(v)
    if not n:
        return {"n": 0, "min": None, "median": None, "p90": None, "p95": None, "p99": None, "max": None,
                "negative": 0, "convention": "nearest-rank"}

    def nr(p):
        return v[max(0, math.ceil(p * n) - 1)]
    return {"n": n, "min": v[0], "median": nr(0.5), "p90": nr(0.9), "p95": nr(0.95), "p99": nr(0.99), "max": v[-1],
            "negative": sum(1 for x in v if x < 0), "convention": "nearest-rank"}


def frac(num, den, **extra) -> dict:
    """Every ratio: explicit numerator/denominator; a zero or unknown denominator gives value None (never 0)."""
    return {"num": num, "den": den, "value": (num / den) if (den and num is not None) else None, **extra}


KERNEL_STATUS = ("recorded", "unavailable", "not_applicable", "unknown")


def kernel_evidence_status(kernel_mode: str | None, kernel_events: list | None) -> str:
    """3d4f.3: what the kernel-notification evidence supports.
    kernel_mode: 'enabled' (event collector ran), 'disabled' (polling only), anything else = unknown.
      disabled                       -> not_applicable (absence of notifications is not loss)
      enabled + recorded list        -> recorded (an empty list is a measured zero)
      enabled + no record (None)     -> unavailable (null, never zero)
      unknown + non-empty list       -> recorded (the records themselves show collection ran)
      unknown + empty list / None    -> unknown (null)"""
    if kernel_mode == "disabled":
        return "not_applicable"
    if kernel_mode == "enabled":
        return "recorded" if kernel_events is not None else "unavailable"
    return "recorded" if kernel_events else "unknown"


def lifecycle_class(o: dict) -> str:
    if o.get("kind") == "proc.exit":
        return "exit"
    return "transition" if o.get("exec_transition") else "creation"


def _window(t: int | None, c: dict, slack_ns: int) -> bool | None:
    """Receipt-time compatibility with a child's lifetime (same CLOCK_MONOTONIC domain); None if t unknown.
    Necessary, not sufficient: a compatible window is never proof of identity."""
    if t is None:
        return None
    hi = c.get("t_reap_ns")
    return t >= c["t_spawn_ns"] and (hi is None or t <= hi + slack_ns)


def classify_observation(o: dict, cand: list[int], children: list[dict], slack_ns: int) -> tuple[str, int | None]:
    """Decision table (see module docstring). Returns (class, child index or None)."""
    st, t = o.get("starttime"), o.get("t_receipt_ns")
    if st is not None:
        exact = [i for i in cand if children[i].get("gt_starttime") == st]
        if len(exact) > 1:
            return "ambiguous", None                          # identical (pid, starttime): tick-granularity collision
        if len(exact) == 1:
            i = exact[0]
            if t is not None and t < children[i]["t_spawn_ns"]:
                return "timing_contradiction", None           # received before it was requested: inconsistent
            return "exact", i
        cand = [i for i in cand if children[i].get("gt_starttime") is None]
        if not cand:
            return "known_mismatch", None                     # conflicts with every known identity: no fallback
    comp = [_window(t, children[i], slack_ns) for i in cand]
    if t is None:                                             # legacy schema: no receipt time -> pid uniqueness only
        return ("pid_only_untimed", cand[0]) if len(cand) == 1 else ("ambiguous", None)
    ok = [i for i, x in zip(cand, comp) if x]
    if len(ok) == 1:
        return "pid_conditional", ok[0]
    return ("ambiguous", None) if ok else ("outside_window", None)


def match_observations(children: list[dict], observations: list[dict],
                       slack_ns: int = DEFAULT_DRAIN_SLACK_NS) -> tuple[dict[int, dict], dict[str, int], list[dict]]:
    by_pid: dict[int, list[int]] = {}
    for i, c in enumerate(children):
        by_pid.setdefault(c["pid"], []).append(i)
    assigned = {i: {"creation": [], "transition": [], "exit": []} for i in range(len(children))}
    counts = dict.fromkeys(MATCH_CLASSES, 0)
    counts["exact_late_receipt"] = 0
    records = []
    for o in observations:
        cand = by_pid.get(o.get("pid"), [])
        if not cand:
            continue                                          # PID of no generated child: outside this evaluation
        cls, i = classify_observation(o, cand, children, slack_ns)
        counts[cls] += 1
        if cls == "exact" and _window(o.get("t_receipt_ns"), children[i], slack_ns) is False:
            counts["exact_late_receipt"] += 1                 # identity still decides; delay is reported, not fatal
        if i is not None:
            assigned[i][lifecycle_class(o)].append((cls, o))
        records.append({"pid": o.get("pid"), "kind": o.get("kind"), "lifecycle": lifecycle_class(o),
                        "classification": cls, "child_index": i})
    return assigned, counts, records


def match_kernel_events(children: list[dict], kernel_events: list | None,
                        slack_ns: int = DEFAULT_DRAIN_SLACK_NS) -> tuple[dict[int, dict], dict[str, int]]:
    """Kernel notifications (type, pid, parent, kernel_ts, harness_receipt_ns, is_thread). Thread events excluded.
    Attribution uses the HARNESS receipt time (same userspace monotonic clock as spawn/reap), never the kernel
    timestamp, and carries no starttime, so it is PID + time only. Exactly one compatible child -> attributed;
    several -> ambiguous (not counted for any child); none -> unattributed. Byte-identical recorded tuples (same
    type, pid, parent, kernel timestamp) are counted once as duplicate_recorded."""
    by_pid: dict[int, list[int]] = {}
    for i, c in enumerate(children):
        by_pid.setdefault(c["pid"], []).append(i)
    per = {i: {"fork": 0, "exec": 0, "exit": 0} for i in range(len(children))}
    counts = dict.fromkeys(("attributed", "attributed_untimed", "ambiguous", "unattributed", "duplicate_recorded",
                            "not_generated_pid"), 0)
    seen = set()
    for e in kernel_events or []:
        if e[5]:
            continue
        key = (e[0], e[1], e[2], e[3])
        if e[3] is not None and key in seen:
            counts["duplicate_recorded"] += 1
            continue
        seen.add(key)
        cand = by_pid.get(e[1], [])
        if not cand:
            counts["not_generated_pid"] += 1
            continue
        t = e[4] if len(e) > 4 else None
        if t is None:
            ok, label = cand, "attributed_untimed"
        else:
            ok, label = [i for i in cand if _window(t, children[i], slack_ns)], "attributed"
        if len(ok) == 1:
            per[ok[0]][e[0]] += 1
            counts[label] += 1
        else:
            counts["ambiguous" if ok else "unattributed"] += 1
    return per, counts


def legacy_creations(child: dict, observations: list[dict]) -> list[dict]:
    """ORIGINAL phase3d2 selection (verified against the backed-up harness): t_ns (poll START) >= t_spawn_ns,
    starttime unknown or equal, non-transition proc.exec, recording order (first = c0)."""
    return [o for o in observations if o.get("pid") == child["pid"] and o.get("t_ns", 0) >= child["t_spawn_ns"]
            and (o.get("starttime") is None or o.get("starttime") == child.get("gt_starttime"))
            and o.get("kind") == "proc.exec" and not o.get("exec_transition")]


def _legacy_kernel(child: dict, kernel_events: list | None) -> dict:
    """ORIGINAL kernel rule: same pid, kernel_ts None or in [spawn - 5 ms, reap + 5 s] (assumes the kernel clock
    equals the userspace monotonic clock; may count one event for several children). Comparison only."""
    lo = child["t_spawn_ns"] - 5_000_000
    hi = (child.get("t_reap_ns") if child.get("t_reap_ns") is not None else child["t_spawn_ns"]) + 5_000_000_000
    ks = [e for e in kernel_events or [] if not e[5] and e[1] == child["pid"] and (e[3] is None or lo <= e[3] <= hi)]
    return {k: sum(e[0] == k for e in ks) for k in ("fork", "exec", "exit")}


def full_metadata_predicate(o: dict | None, child: dict, sleeper: str | None, harness_pid: int | None) -> bool | None:
    """ORIGINAL predicate, unchanged: name == comm AND exe == sleeper AND ppid == harness pid AND starttime ==
    ground truth (note: original equality makes unknown == unknown true). None when the targets are unavailable."""
    if sleeper is None or harness_pid is None:
        return None
    return bool(o and o.get("name") == COMM and o.get("exe") == sleeper and o.get("ppid") == harness_pid
                and o.get("starttime") == child.get("gt_starttime"))


def field_status(o: dict | None, k: str) -> str:
    """present | empty_uncertain (cmdline "" : production uses "" for both empty argv and some failed reads, with
    no per-observation provenance) | unavailable (None) | not_recorded (key absent from the artifact)."""
    if o is None or k not in o:
        return "not_recorded"
    v = o[k]
    if v is None:
        return "unavailable"
    if k == "cmdline" and v == "":
        return "empty_uncertain"
    return "present"                                          # 0 is a valid uid/gid/ppid


def kfrac(rs: list[dict], key: str, n: int, status: str, legacy: bool = False) -> dict:
    """Kernel capture ratio: computed only for recorded evidence; otherwise numerator and value are null with the
    status (unavailable / not_applicable / unknown); the generated-process denominator is kept."""
    if status != "recorded":
        return frac(None, n, status=status)
    vals = [(r["legacy_k"][key] if legacy else r[key]) for r in rs]
    return frac(sum(v >= 1 for v in vals), n, status=status)


def evaluate(children: list[dict], observations: list[dict], *, sleeper: str | None, harness_pid: int | None,
             group_key: str, kernel_events: list | None = None, slack_ns: int = DEFAULT_DRAIN_SLACK_NS,
             ground_truth_sources: dict | None = None, kernel_mode: str | None = None) -> dict:
    """sleeper / harness_pid: independent ground truth (None = unavailable: dependent correctness metrics become
    unavailable; they are NEVER inferred from the observations being scored)."""
    assigned, counts, records = match_observations(children, observations, slack_ns)
    kstatus = kernel_evidence_status(kernel_mode, kernel_events)
    krec = kstatus == "recorded"
    kper, kcounts = match_kernel_events(children, kernel_events if krec else None, slack_ns)
    if not krec:
        kcounts = None
    per, groups = [], {}
    for i, ch in enumerate(children):
        a = assigned[i]
        exact_c = [o for c, o in a["creation"] if c == "exact"]
        cond_c = [o for c, o in a["creation"] if c != "exact"]
        c0 = (exact_c or cond_c or [None])[0]                 # first exact creation, else first conditional
        c0_class = None if c0 is None else ("exact" if exact_c else next(c for c, o in a["creation"] if o is c0))
        lc0 = (legacy_creations(ch, observations) or [None])[0]
        lk = _legacy_kernel(ch, kernel_events) if krec else None
        gt_ppid = ch.get("gt_ppid") if ch.get("gt_ppid") is not None else harness_pid
        gt_cmd = f"{sleeper} {ch['lifetime_s']!r}" if (sleeper and ch.get("lifetime_s") is not None) else None
        st = {k: field_status(c0, k) for k in AVAIL_FIELDS}

        def corr(k, target):
            return None if (st[k] != "present" or target is None) else (c0.get(k) == target)
        rec = {
            "pid": ch["pid"], "group": ch.get(group_key),
            "k_fork": kper[i]["fork"] if krec else None, "k_exec": kper[i]["exec"] if krec else None,
            "k_exit": kper[i]["exit"] if krec else None,
            "legacy_k": lk,
            "creations": len(a["creation"]), "creations_exact": len(exact_c), "creation_match": c0_class,
            "transitions": len(a["transition"]), "exits": len(a["exit"]),
            "exits_exact": sum(1 for c, _ in a["exit"] if c == "exact"),
            "field_status": st,
            "correct": {"name": corr("name", COMM), "exe": corr("exe", sleeper), "ppid": corr("ppid", gt_ppid),
                        "starttime": corr("starttime", ch.get("gt_starttime")), "cmdline": corr("cmdline", gt_cmd)},
            "full_metadata": full_metadata_predicate(c0, ch, sleeper, harness_pid),
            "full_metadata_unknown_starttime": bool(c0 and c0.get("starttime") is None),
            "legacy_matched_creation": lc0 is not None,
            "legacy_full_metadata": full_metadata_predicate(lc0, ch, sleeper, harness_pid),
            "latency_spawn_request_to_receipt_ms":
                (c0["t_receipt_ns"] - ch["t_spawn_ns"]) / 1e6 if c0 and c0.get("t_receipt_ns") is not None else None,
            "latency_spawn_completion_to_receipt_ms":
                (c0["t_receipt_ns"] - ch["t_popen_return_ns"]) / 1e6
                if c0 and c0.get("t_receipt_ns") is not None and ch.get("t_popen_return_ns") is not None else None,
            "gt_starttime_available": ch.get("gt_starttime") is not None,
        }
        per.append(rec)
        groups.setdefault(rec["group"], []).append(rec)

    summary = {}
    for g, rs in groups.items():
        n = len(rs)
        matched = [r for r in rs if r["creations"] >= 1]
        m = len(matched)
        avail = {}
        for k in AVAIL_FIELDS:
            c = {s: sum(1 for r in matched if r["field_status"][k] == s)
                 for s in ("present", "empty_uncertain", "unavailable", "not_recorded")}
            avail[k] = frac(c["present"] if not c["not_recorded"] else None, m, **c,
                            **({"note": "field not recorded by this artifact schema"} if c["not_recorded"] else {}))
        correct = {}
        for k in ("name", "exe", "ppid", "starttime", "cmdline"):
            elig = [r for r in matched if r["correct"][k] is not None]
            correct[k] = frac(sum(1 for r in elig if r["correct"][k]), len(elig),
                              incorrect=sum(1 for r in elig if r["correct"][k] is False))

        def fm(key):
            vals = [r[key] for r in rs]
            if any(v is None for v in vals):
                return frac(None, None, note="ground truth (sleeper path / harness pid) unavailable")
            return frac(sum(vals), n)
        lc = sum(r["legacy_matched_creation"] for r in rs)
        summary[g] = {
            "generated": n,
            "kernel_evidence": kstatus,
            **{f"kernel_{kk}_captured": kfrac(rs, f"k_{kk}", n, kstatus) for kk in ("fork", "exec", "exit")},
            "creation_captured": frac(m, n),
            "creation_captured_exact": frac(sum(r["creation_match"] == "exact" for r in rs), n),
            "creation_captured_conditional": frac(sum(r["creation_match"] not in (None, "exact") for r in rs), n),
            "exit_captured": frac(sum(r["exits"] >= 1 for r in rs), n),
            "exit_captured_exact": frac(sum(r["exits_exact"] >= 1 for r in rs), n),
            "missing_creation": n - m,
            "missing_exit": sum(1 for r in rs if r["exits"] == 0),
            "duplicate_creations": sum(max(0, r["creations"] - 1) for r in rs),
            "duplicate_exits": sum(max(0, r["exits"] - 1) for r in rs),
            "transitions": sum(r["transitions"] for r in rs),
            "availability": avail, "correctness": correct,
            "full_metadata": fm("full_metadata"),
            "full_metadata_unknown_starttime": sum(r["full_metadata_unknown_starttime"] and bool(r["full_metadata"])
                                                   for r in rs),
            "legacy_creation_captured": frac(lc, n, original_rounding=round(lc / n, 4) if n else None),
            "legacy_full_metadata": fm("legacy_full_metadata"),
            "legacy_kernel_captured": {k: kfrac(rs, k, n, kstatus, legacy=True) for k in ("fork", "exec", "exit")},
            "latency_spawn_request_to_receipt_ms": percentiles([r["latency_spawn_request_to_receipt_ms"] for r in rs]),
            "latency_spawn_completion_to_receipt_ms":
                percentiles([r["latency_spawn_completion_to_receipt_ms"] for r in rs]),
        }
    return {"methodology_version": METHODOLOGY_VERSION, "match_counts": counts, "kernel_evidence": kstatus,
            "kernel_match_counts": kcounts,
            "ground_truth_sources": ground_truth_sources or {}, "summary": summary, "per_child": per,
            "observation_matches": records}


def interpret_diagnostics(d: dict | None) -> dict:
    """Separates intentional rejection, retrieval failure, attribution uncertainty, suppression and parent lookups.
    Keys absent from an older diagnostics schema are reported as None (unavailable), never as 0."""
    d = d or {}
    ev = d.get("event_collector")
    out: dict[str, Any] = {"mode": d.get("mode")}
    if ev is None:
        return {**out, "event_collector": None}
    failed = ev.get("enrichment_failed")
    out["retrieval_failures"] = None if failed is None else {k: v for k, v in failed.items()
                                                           if not k.endswith(":rejected")}
    out["intentional_fork_rejections"] = None if failed is None else failed.get("fork:rejected", 0)
    attr = ev.get("attribution")
    out["withheld_exec_notifications"] = None if attr is None else attr.get("exec_mismatch_ambiguous")
    out["fork_parent_mismatch"] = None if attr is None else attr.get("fork_parent_mismatch")
    out["exit_not_zombie"] = None if attr is None else attr.get("exit_not_zombie")
    out["lifecycle"] = ev.get("lifecycle")
    out["parent_lookup"] = ev.get("parent_lookup")
    out["identity_without_metadata"] = ev.get("identity_without_metadata")
    out["loss_indications"] = ev.get("loss_events")
    out["loss_note"] = ("loss indications count ENOBUFS/queue-drop/socket events; the number of lost kernel "
                        "notifications is unknown, and zero indications do not prove complete delivery")
    out["registry_suppressed"] = (d.get("registry") or {}).get("suppressed")
    out["event_duplicates_suppressed"] = ev.get("duplicates_suppressed")
    out["poller_dedup_suppressed"] = d.get("poller_dedup_suppressed")
    return out

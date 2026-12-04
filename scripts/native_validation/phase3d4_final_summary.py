"""Phase 3D.4 final offline verification summary (read-only on every input; compact output).

    python scripts/native_validation/phase3d4_final_summary.py --out SUMMARY.md \\
        --hist-concurrent RESCORE_DIR [...] --hist-lifetimes RESCORE_DIR [...] \\
        --fresh RESCORE_DIR [...] [--expect-recovery SRC_NAME:LEGACY:CORRECTED ...]

Each RESCORE_DIR is an output directory of rescore_experiment.py (contains rescore.json). Aggregates only the
per-(rep, mode, group) summary rows; never prints raw observations. Exit status 1 if any check FAILS.
Checks:
  K1 historical concurrent events/hybrid kernel evidence == unavailable (null numerators), polling == not_applicable
  K2 historical lifetime events/hybrid kernel evidence == recorded; polling == not_applicable
  K3 fresh rescoring: observation capture, exact capture, full_metadata, legacy creation/full metadata equal to the
     ORIGINAL live summary of the same experiment (schema >= 3 sources only)
  K4 fresh kernel capture: recorded -> equal to the original live values; unavailable -> original preserved
  K5 --expect-recovery: summed legacy vs corrected creations for a source equal the supplied values
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

KERNEL = ("fork", "exec", "exit")
OBS_KEYS = ("creation_captured", "creation_captured_exact", "exit_captured", "full_metadata",
            "legacy_creation_captured", "legacy_full_metadata")


def load(d: Path) -> dict:
    return json.loads((Path(d) / "rescore.json").read_text())


def num(x):
    return x.get("num") if isinstance(x, dict) else x


def rows(doc: dict):
    """(rep, mode, group, summary) for every rescored group."""
    for r in doc["rescored"]:
        for g, s in r["summary"].items():
            yield r.get("rep"), r.get("mode"), g, s, r.get("kernel_evidence")


def original_rows(doc: dict) -> dict:
    out = {}
    for row in doc.get("original_summary") or []:
        g = row.get("lifetime", row.get("batch"))
        out[(row.get("rep"), row.get("mode"), str(g))] = row
    return out


def totals(doc: dict) -> dict:
    t: dict = {}
    for rep, mode, g, s, ke in rows(doc):
        m = t.setdefault(mode, {"generated": 0, **{k: 0 for k in OBS_KEYS}, "kernel_evidence": set()})
        m["generated"] += s["generated"]
        for k in OBS_KEYS:
            v = num(s.get(k))
            m[k] = None if (v is None or m[k] is None) else m[k] + v
        m["kernel_evidence"].add(ke)
        for kk in KERNEL:
            v = num(s.get(f"kernel_{kk}_captured"))
            key = f"kernel_{kk}"
            m[key] = None if (v is None or m.get(key, 0) is None) else m.get(key, 0) + v
    for m in t.values():
        m["kernel_evidence"] = ",".join(sorted(x or "?" for x in m["kernel_evidence"]))
    return t


def fmt(v):
    return "null" if v is None else str(v)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--hist-concurrent", nargs="*", default=[], type=Path)
    ap.add_argument("--hist-lifetimes", nargs="*", default=[], type=Path)
    ap.add_argument("--fresh", nargs="*", default=[], type=Path)
    ap.add_argument("--expect-recovery", nargs="*", default=[])
    a = ap.parse_args(argv)
    lines, checks = ["# Phase 3D.4 final offline verification", ""], []

    def check(name, ok, detail):
        checks.append((name, "PASS" if ok else "FAIL", detail))

    docs = {}
    for kind, dirs in (("historical concurrent", a.hist_concurrent), ("historical lifetimes", a.hist_lifetimes),
                       ("fresh", a.fresh)):
        for d in dirs:
            doc = load(d)
            src = Path(doc["source_experiment"]).name
            docs[src] = doc
            lines += [f"## {kind}: {src}", f"source schema {doc.get('source_schema_version')}, source methodology "
                      f"{doc.get('source_methodology_version')}, evaluation {doc.get('evaluation_methodology_version')}",
                      "", "| mode | generated | creations | exact | exits | full_md | legacy_creations | legacy_full_md "
                      "| kernel fork/exec/exit | kernel evidence |", "|---|---|---|---|---|---|---|---|---|---|"]
            for mode, m in totals(doc).items():
                lines.append(f"| {mode} | {m['generated']} | {fmt(m['creation_captured'])} | "
                             f"{fmt(m['creation_captured_exact'])} | {fmt(m['exit_captured'])} | "
                             f"{fmt(m['full_metadata'])} | {fmt(m['legacy_creation_captured'])} | "
                             f"{fmt(m['legacy_full_metadata'])} | "
                             f"{'/'.join(fmt(m['kernel_' + k]) for k in KERNEL)} | {m['kernel_evidence']} |")
            lines += [f"limitations: {'; '.join(doc.get('limitations') or []) or 'none listed'}", ""]
            for rep, mode, g, s, ke in rows(doc):
                want = {"polling": "not_applicable"}.get(mode)
                if kind == "historical concurrent" and mode in ("events", "hybrid"):
                    want = "unavailable"
                if kind == "historical lifetimes" and mode in ("events", "hybrid"):
                    want = "recorded"
                if want is not None:
                    nulls = all(num(s[f"kernel_{k}_captured"]) is None for k in KERNEL)
                    ok = ke == want and (nulls if want != "recorded" else not nulls)
                    check("K1/K2 kernel evidence", ok, f"{src} rep={rep} {mode} {g}: {ke} (expected {want})")
            if kind == "fresh":
                orig = original_rows(doc)
                if (doc.get("source_schema_version") or 1) < 3:
                    check("K3 fresh comparability", False, f"{src}: source schema < 3")
                    continue
                for rep, mode, g, s, ke in rows(doc):
                    o = orig.get((rep, mode, str(g)))
                    if o is None:
                        check("K3 fresh row present", False, f"{src} rep={rep} {mode} {g}: no original row")
                        continue
                    diff = [k for k in OBS_KEYS if k in o and num(o[k]) != num(s.get(k))]
                    check("K3 fresh observation metrics unchanged", not diff,
                          f"{src} rep={rep} {mode} {g}" + (f": differs {diff}" if diff else ""))
                    for k in KERNEL:
                        new, old = num(s[f"kernel_{k}_captured"]), num(o.get(f"kernel_{k}_captured"))
                        if ke == "recorded":
                            check("K4 fresh kernel unchanged", new == old, f"{src} rep={rep} {mode} {g} {k}: "
                                  f"{fmt(old)} -> {fmt(new)}")
                        elif ke == "unavailable":
                            agg = [x for x in (doc_run(doc, rep, mode) or {}).get("original_kernel_aggregate") or []]
                            check("K4 original kernel aggregate preserved", bool(agg) or old is None,
                                  f"{src} rep={rep} {mode} {g} {k}: recomputation unavailable, original {fmt(old)}")
    for spec in a.expect_recovery:
        name, leg, cor = spec.rsplit(":", 2)
        doc = docs.get(name)
        if doc is None:
            check("K5 recovery", False, f"{name}: not rescored")
            continue
        t = totals(doc)
        sl = sum(m["legacy_creation_captured"] or 0 for m in t.values())
        sc = sum(m["creation_captured"] or 0 for m in t.values())
        check("K5 recovery", (sl, sc) == (int(leg), int(cor)), f"{name}: legacy {sl} corrected {sc} "
              f"(expected {leg}/{cor})")
    fails = [c for c in checks if c[1] == "FAIL"]
    by = {}
    for n, r, _ in checks:
        by.setdefault((n, r), 0)
        by[(n, r)] += 1
    lines += ["## Checks", ""] + [f"- {n}: {r} x{c}" for (n, r), c in sorted(by.items())]
    lines += [f"  - FAIL {d}" for _, _, d in fails[:50]]
    lines += ["", f"RESULT: {'FAIL' if fails else 'PASS'} ({len(checks) - len(fails)}/{len(checks)} checks passed)"]
    a.out.parent.mkdir(parents=True, exist_ok=True)
    if a.out.exists():
        raise SystemExit(f"refusing to overwrite {a.out}")
    a.out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"\nsummary written: {a.out}")
    return 1 if fails else 0


def doc_run(doc, rep, mode):
    return next((r for r in doc["rescored"] if r.get("rep") == rep and r.get("mode") == mode), None)


if __name__ == "__main__":
    raise SystemExit(main())

"""Bounded admission and offline verification for Phase 3D.8 resource recovery."""

from math import isfinite

POLICY = {
    "max_children": 100,
    "minimum_mem_available_kib": 512 * 1024,
    "load_per_online_cpu": 2,
    "poll_interval_s": 15,
    "max_episode_s": 180,
    "max_cumulative_s": 300,
}
SCHEMA = "phase3d8-resource-recovery-v1"
STOP_STATUSES = {
    "resource_pressure_exhausted": "blocked_resource_pressure",
    "resource_precondition_failed": "blocked_resource_precondition",
    "campaign_deadline_exhausted": "skipped_global_timeout",
    "interrupted_during_recovery": "blocked_interruption",
    "source_integrity_changed": "blocked_source_integrity",
}


def _nonnegative_number(value):
    return type(value) in (int, float) and isfinite(value) and value >= 0


def assess(peak, env):
    """Separate permanent preconditions from transient pressure at the existing safety limits."""
    if type(peak) is not int or not 0 <= peak <= POLICY["max_children"]:
        return "permanent", "planned child peak is missing or exceeds the configured limit"
    if not isinstance(env, dict):
        return "permanent", "resource measurements are unavailable or invalid"
    memory = env.get("memory_available_kib")
    cpu = env.get("cpu_count")
    load = env.get("load_average")
    if type(memory) is not int or memory < 0:
        return "permanent", "MemAvailable is unavailable or invalid"
    if type(cpu) is not int or cpu < 1:
        return "permanent", "online CPU count is unavailable or invalid"
    if not isinstance(load, list) or not load or not _nonnegative_number(load[0]):
        return "permanent", "one-minute load average is unavailable or invalid"
    if memory < POLICY["minimum_mem_available_kib"]:
        return "pressure", "less than 512 MiB is currently available"
    if load[0] > cpu * POLICY["load_per_online_cpu"]:
        return "pressure", "one-minute load exceeds twice the online CPU count"
    return "ready", "resource preflight passed"


class Recovery:
    """One campaign-wide budget shared by post-regression and between-workload waits."""

    def __init__(self, budget, *, clock, sleep, sample, verify_source, save, progress):
        self.clock = clock
        self.sleep = sleep
        self.sample = sample
        self.verify_source = verify_source
        self.save = save
        self.progress = progress
        self.started = clock()
        self.deadline = self.started + budget
        self.recovered_time = 0.0
        self.evidence = {"schema": SCHEMA, "policy": dict(POLICY), "campaign_budget_s": budget, "gates": []}
        self.save(self.evidence)

    def remaining(self):
        return self.deadline - self.clock()

    def check(self, row):
        gate = {"output": row["output"], "checks": [], "requested_wait_s": 0.0,
                "started_s": self.clock() - self.started, "outcome": "checking"}
        self.evidence["gates"].append(gate)
        pressure_at = None
        recovery_deadline = None

        def finish(outcome, reason):
            ended = self.clock()
            waited = 0.0 if pressure_at is None else ended - pressure_at
            self.recovered_time += waited
            gate.update(outcome=outcome, reason=reason, ended_s=ended - self.started, recovery_elapsed_s=waited)
            self.save(self.evidence)
            if pressure_at is not None or outcome != "ready":
                self.progress(f"resource stabilization {outcome} for {row['output']} after {waited:.1f}s: {reason}")
            return outcome, reason

        def budget_exhausted():
            if self.remaining() < 1:
                return "campaign_deadline_exhausted", "campaign deadline reached during resource admission"
            if recovery_deadline is not None and self.clock() >= recovery_deadline:
                return "resource_pressure_exhausted", "resource recovery episode or campaign recovery budget exhausted"
            return None

        try:
            while True:
                exhausted = budget_exhausted()
                if exhausted:
                    return finish(*exhausted)
                if not self.verify_source():
                    return finish("source_integrity_changed", "candidate changed before workload launch")
                exhausted = budget_exhausted()
                if exhausted:
                    return finish(*exhausted)

                sample = self.sample()
                decision, reason = assess(row.get("estimated_peak_children", 0), sample)
                now = self.clock()
                gate["checks"].append({"at_s": now - self.started, "sample": sample,
                                       "decision": decision, "reason": reason})
                row["resource_preflight"] = sample
                exhausted = budget_exhausted()
                if exhausted:
                    return finish(*exhausted)
                if decision == "ready":
                    if pressure_at is not None and not self.verify_source():
                        return finish("source_integrity_changed", "candidate changed during resource recovery")
                    exhausted = budget_exhausted()
                    return finish(*exhausted) if exhausted else finish("ready", reason)
                if decision == "permanent":
                    return finish("resource_precondition_failed", reason)

                if pressure_at is None:
                    pressure_at = now
                    remaining_budget = max(0.0, POLICY["max_cumulative_s"] - self.recovered_time)
                    recovery_deadline = now + min(POLICY["max_episode_s"], remaining_budget)
                    gate["pressure_started_s"] = now - self.started
                    gate["outcome"] = "waiting"
                    self.progress(f"resource stabilization waiting before {row['output']}")
                self.progress(f"resource sample for {row['output']}: load={sample['load_average'][0]:.2f}, "
                              f"cpus={sample['cpu_count']}, available_kib={sample['memory_available_kib']}: {reason}")
                until = min(self.deadline, recovery_deadline)
                delay = until - self.clock()
                if delay <= 0:
                    outcome = "campaign_deadline_exhausted" if until == self.deadline else "resource_pressure_exhausted"
                    return finish(outcome, "no resource recovery time remains")
                delay = min(POLICY["poll_interval_s"], delay)
                gate["requested_wait_s"] += delay
                self.save(self.evidence)
                # Account for time spent writing evidence before requesting the sleep.
                self.sleep(max(0.0, min(delay, until - self.clock())))
        except KeyboardInterrupt:
            return finish("interrupted_during_recovery", "operator interrupted resource admission")


def audit(record, matrix):
    """Recompute recorded gate decisions and check that every attempted workload was admitted."""
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        return {"valid": False, "reason": "missing or unrecognized resource admission evidence"}
    try:
        return _audit(record, matrix)
    except (AssertionError, KeyError, TypeError, ValueError, IndexError) as exc:
        return {"valid": False, "reason": str(exc) or "invalid resource admission evidence"}


def _require(value, message):
    if not value:
        raise ValueError(message)


def _audit(record, matrix):
    budget = matrix["max_duration_s"]
    _require(record["policy"] == matrix.get("resource_policy") == POLICY and
             record["campaign_budget_s"] == budget and type(budget) is int and budget > 0,
             "resource policy or campaign budget mismatch")
    rows = [*matrix["native"], *matrix["synthetic"]]
    gates = record["gates"]
    _require(isinstance(gates, list) and len(gates) <= len(rows), "invalid resource gate count")
    previous_end = recovered_time = sleep_requested = 0.0
    recovered = 0
    for index, gate in enumerate(gates):
        row = rows[index]
        start, end = gate["started_s"], gate["ended_s"]
        elapsed, requested = gate["recovery_elapsed_s"], gate["requested_wait_s"]
        outcome = gate["outcome"]
        _require(gate["output"] == row["output"] and
                 all(_nonnegative_number(n) for n in (start, end, elapsed, requested)) and previous_end <= start <= end,
                 "resource gate order or timing mismatch")
        previous = start
        checks = gate["checks"]
        pressure = None
        for check in checks:
            now = check["at_s"]
            _require(_nonnegative_number(now) and previous <= now <= end, "invalid resource sample time")
            previous = now
            decision = assess(row.get("estimated_peak_children", 0), check["sample"])
            _require((check["decision"], check["reason"]) == decision, "incorrect resource decision")
            if check["decision"] == "pressure" and pressure is None:
                pressure = now
        _require(all(check["decision"] == "pressure" for check in checks[:-1]),
                 "resource recovery continued after a conclusive sample")
        # The last sample can observe pressure while the campaign budget itself is expiring.
        begins = gate.get("pressure_started_s")
        _require((begins is None and elapsed == requested == 0) or (
            begins is not None and begins == pressure and abs(elapsed - (end - begins)) < 1e-6
            and requested <= min(POLICY["max_episode_s"], POLICY["max_cumulative_s"] - recovered_time,
                                 budget - begins) + 1e-6),
                 "resource recovery time exceeds configured limits")
        if outcome == "ready":
            _require(checks and checks[-1]["decision"] == "ready" and
                     row.get("resource_preflight") == checks[-1]["sample"] and checks[-1]["at_s"] <= budget - 1
                     and elapsed <= POLICY["max_episode_s"] and recovered_time + elapsed <= POLICY["max_cumulative_s"],
                     "workload lacks a healthy resource sample within budget")
            recovered += begins is not None
        else:
            _require(outcome in STOP_STATUSES and index == len(gates) - 1 and
                     all(tail["status"] == STOP_STATUSES[outcome] and not tail.get("argv") for tail in rows[index:]),
                     "terminal resource outcome disagrees with the unexecuted workload")
            if outcome == "resource_precondition_failed":
                _require(checks and checks[-1]["decision"] == "permanent", "permanent rejection lacks a matching resource sample")
            if outcome == "resource_pressure_exhausted":
                _require(begins is not None and (elapsed >= POLICY["max_episode_s"] - 1e-6 or
                         recovered_time + elapsed >= POLICY["max_cumulative_s"] - 1e-6),
                         "recorded resource exhaustion occurred before the recovery limit")
        recovered_time += elapsed
        sleep_requested += requested
        previous_end = end
    for index, row in enumerate(rows):
        if row.get("argv") or row["status"] not in ({"planned"} | set(STOP_STATUSES.values())):
            launched = row.get("launch_elapsed_s")
            _require(index < len(gates) and gates[index]["outcome"] == "ready" and row.get("argv") and
                     _nonnegative_number(launched) and gates[index]["ended_s"] - 1e-6 <= launched <= budget - 1,
                     "attempted workload has no passing resource admission within the campaign budget")
    return {"valid": True, "gate_count": len(gates), "recovered_episodes": recovered,
            "recovery_elapsed_s": recovered_time, "requested_wait_s": sleep_requested,
            "last_outcome": gates[-1]["outcome"] if gates else None, "policy": dict(POLICY)}

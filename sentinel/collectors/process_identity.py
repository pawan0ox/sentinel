"""Identity-aware de-duplication shared by the polling ProcessCollector and the event-driven ProcessEventCollector.

Both collectors ``claim`` a lifecycle fact before emitting it; the first claimant emits, later claims of the same
fact are suppressed and counted. Facts are keyed by the existing identity model ``(pid, starttime)``:

    ("create", pid, starttime)                 PROCESS_CREATED
    ("exec", pid, starttime, new_name, exe)    exec transition
    ("exit", pid, starttime)                   PROCESS_EXITED

Exact matching: a fact with a known starttime is suppressed only by the identical fact; two different known
starttimes for one PID are different processes and are never suppressed (PID reuse).

PID-level matching (Phase 3D.3, symmetric). When the event source cannot enrich a process (it vanished before
/proc could be read) it claims ``starttime=None``. A ``create``/``exit`` claim whose starttime is unknown on ONE side
is matched to a claim of the same kind and pid on the other side, in EITHER arrival order:

    unknown -> known   (event source first, poller later)      counted as suppressed_unenriched_match
    known   -> unknown (poller first, delayed event later)      counted as suppressed_known_match

A starttime-less claim cannot prove it is the same process, so the match is accepted only when the registry has
seen no lifecycle change for that pid in between: an unknown-side ``create`` matches only if no ``exit`` for the pid
was claimed after the earlier ``create``; an unknown-side ``exit`` matches only if no ``create`` was claimed after the
earlier ``exit``. Otherwise the PID is treated as reused, the claim is emitted, and ``pid_match_rejected_lifecycle``
is incremented. The match also expires after ``unenriched_match_s``. Residual ambiguity (documented): if a PID is
reused and the earlier holder's EXIT was never claimed by either source (lost events), a starttime-less claim for
the new holder within the window is suppressed. A starttime-less exact key (e.g. two ("create", pid, None)
claims) is likewise only a duplicate within ``unenriched_match_s`` and the same lifecycle.

Bounded: exact facts expire after ``ttl_s`` and the oldest are evicted beyond ``max_entries`` (evictions counted);
PID-level indices expire after ``unenriched_match_s``. One instance is created per runtime and injected into both
collectors (no module-level state). All methods are thread-safe; the timestamp of a claim is read while holding
the lock, so ``_facts`` is always in chronological insertion order (the TTL sweep in ``_expire`` relies on this).

Phase 3D.6F: ``continuity_boundary()`` (reported by a source on transport loss or session restart) closes the
residual ambiguity whenever the gap was reported: PID-level matches against claims recorded at or before the
boundary are rejected (``pid_match_rejected_boundary``); exact matching is unchanged.

Known limitations (deferred, documented): the residual ambiguity above (when NO boundary was reported) is asserted by
``tests/test_process_identity_registry.py::test_documented_limitation_pid_reuse_with_missed_exit_and_unknown_starttime``;
the PID-level indices are swept in full on every claim and have no hard size cap (bounded only by the window);
exec transitions are matched exactly only (no cross-collector matching when name/exe differ or are unknown); an
unknown-starttime exact key accepted after a lifecycle change or expiry is not counted in
``pid_match_rejected_lifecycle``.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Callable, Hashable

_LIFECYCLE = ("create", "exit")
_OPPOSITE = {"create": "exit", "exit": "create"}


class ProcessIdentityRegistry:
    def __init__(self, ttl_s: float = 600.0, max_entries: int = 100_000, unenriched_match_s: float = 5.0,
                 max_pid_entries: int | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.ttl_s = ttl_s
        self.max_entries = max_entries
        self.max_pid_entries = max_entries if max_pid_entries is None else max(0, max_pid_entries)
        self.unenriched_match_s = unenriched_match_s
        self.clock = clock
        self._seq = 0                                                        # claim order (clock may tie)
        self._facts: OrderedDict[Hashable, tuple[float, str, int]] = OrderedDict()  # key -> (time, source, seq)
        self._unenriched: OrderedDict[tuple[str, int], tuple[float, int]] = OrderedDict()
        self._known: OrderedDict[tuple[str, int], tuple[float, int]] = OrderedDict()
        self._latest: OrderedDict[tuple[str, int], tuple[float, int]] = OrderedDict()
        self._pid_indices_disabled = False
        self._lock = threading.Lock()
        self.stats = {"claimed": 0, "suppressed": 0, "suppressed_unenriched_match": 0, "suppressed_known_match": 0,
                      "pid_match_rejected_lifecycle": 0, "expired": 0, "evicted": 0,
                      "pid_match_rejected_boundary": 0, "continuity_boundaries": 0,
                      "stale_provenance_claims": 0, "pid_matching_disabled": 0,
                      "pid_index_overflow": 0}
        # Phase 3D.6F: claim sequence at the latest continuity boundary (transport loss / session restart reported by
        # a source). PID-level evidence (a starttime-less claim on either side) recorded at or before it cannot match
        # across it: the PID may have been reused inside the unobserved interval. Exact (pid, starttime) matching is
        # unaffected. One integer: O(1) per boundary, no registry reset.
        self._pid_floor = 0
        # A queued observation can be claimed long after it was constructed.  The claim sequence alone is not
        # provenance: a pre-boundary pid-only observation claimed after the boundary would otherwise be treated as
        # fresh evidence and could suppress the current holder of a reused PID.  Callers may attach the generation
        # they observed when the fact was constructed; stale generations remain eligible for exact identity
        # de-duplication but never participate in PID-only matching.
        self._boundary_generation = 0
        self.suppressed_by_source: dict[str, int] = {}

    def _expire(self, now: float) -> None:
        while self._facts:
            k, (t, _, _) = next(iter(self._facts.items()))
            if now - t <= self.ttl_s:
                break
            self._facts.popitem(last=False)
            self.stats["expired"] += 1
        for index in (self._unenriched, self._known, self._latest):
            while index:
                k, (t, _) = next(iter(index.items()))
                if now - t <= self.unenriched_match_s:
                    break
                index.popitem(last=False)

    def _same_lifecycle(self, kind: str, pid: int, ref_seq: int) -> bool:
        """True if no opposite lifecycle claim (exit after a create / create after an exit) for ``pid`` was
        recorded after the reference claim, i.e. the pid has not visibly moved on to another process."""
        opp = self._latest.get((_OPPOSITE[kind], pid))
        return opp is None or opp[1] < ref_seq

    def continuity_generation(self) -> int:
        """Return the latest published continuity generation for observation provenance."""
        with self._lock:
            return self._boundary_generation

    def continuity_boundary(self, source: str = "") -> int:
        """Phase 3D.6F: a source reports that lifecycle notifications may have been missed from now back to its last
        verified point. Later PID-level (starttime-less) matches against earlier claims are rejected (duplicate-safe
        uncertainty is preferred to merging two processes). Exact facts and their suppression are kept. The returned
        generation can be attached to observations until they are claimed."""
        with self._lock:
            self._pid_floor = self._seq
            self._boundary_generation += 1
            self.stats["continuity_boundaries"] += 1
            return self._boundary_generation

    def _pid_match(self, kind: str, pid: int, starttime: int | None) -> str | None:
        """Name of the PID-level match that makes this claim a duplicate, or None."""
        if kind not in _LIFECYCLE:
            return None
        other = self._unenriched if starttime is not None else self._known
        ref = other.get((kind, pid))
        if ref is None:
            return None
        if ref[1] <= self._pid_floor:
            self.stats["pid_match_rejected_boundary"] += 1
            return None
        if not self._same_lifecycle(kind, pid, ref[1]):
            self.stats["pid_match_rejected_lifecycle"] += 1
            return None
        return "suppressed_unenriched_match" if starttime is not None else "suppressed_known_match"

    def claim(self, kind: str, pid: int, starttime: int | None, *extra: Hashable,
              continuity_generation: int | None = None, allow_pid_match: bool = True,
              source: str = "", observation=None) -> bool:
        """Claim one observed fact. A managed observation can release its exact claim before fan-out."""
        key = (kind, pid, starttime, *extra)
        with self._lock:
            # read the clock inside the critical section: insertion order == timestamp order == sequence order,
            # which _expire() relies on (it stops at the first unexpired fact)
            now = self.clock()
            self._expire(now)
            # A fact created before a boundary can still be emitted afterward, but it cannot be promoted into current
            # PID-level evidence.  Exact (pid, starttime) identity remains safe and keeps its historical
            # deduplication behavior.
            stale_provenance = (continuity_generation is not None
                                and continuity_generation < self._boundary_generation)
            if stale_provenance:
                self.stats["stale_provenance_claims"] += 1
            allow_pid_match = allow_pid_match and not self._pid_indices_disabled
            if not allow_pid_match and starttime is None and kind in ("create", "exec", "exit"):
                # The event is real, but its subject is not attributable beyond the PID. Do not retain it as a
                # registry fact: neither a current exact fact nor another pid-only fact can prove identity here.
                self.stats["claimed"] += 1
                self.stats["pid_matching_disabled"] += 1
                return True
            fact = self._facts.get(key)
            # exact match. A starttime-less key is only pid-level evidence, so for create/exit it additionally needs
            # the match window and the same lifecycle (else: possibly a reused PID -> emit)
            dup = fact is not None and (starttime is not None or kind not in _LIFECYCLE or (not stale_provenance and
                now - fact[0] <= self.unenriched_match_s and self._same_lifecycle(kind, pid, fact[2])
                and fact[2] > self._pid_floor))
            if not dup and allow_pid_match and not stale_provenance:
                match = self._pid_match(kind, pid, starttime)
                if match:
                    dup = True
                    self.stats[match] += 1
            if dup:
                self.stats["suppressed"] += 1
                self.suppressed_by_source[source] = self.suppressed_by_source.get(source, 0) + 1
                return False
            self._seq += 1
            self._facts[key] = (now, source, self._seq)
            self._facts.move_to_end(key)
            if kind in _LIFECYCLE and not stale_provenance:
                if allow_pid_match:
                    for index in (self._latest, self._unenriched if starttime is None else self._known):
                        index[(kind, pid)] = (now, self._seq)
                        index.move_to_end((kind, pid))
                    if (len(self._unenriched) + len(self._known) + len(self._latest)
                            > self.max_pid_entries):
                        # Fuzzy PID matching can suppress a legitimate event after PID reuse.  Once the bounded
                        # index budget is exhausted, disable fuzzy matching for this registry lifetime; exact
                        # (pid,starttime) facts remain available and correct, while uncertain facts may duplicate.
                        self._pid_indices_disabled = True
                        self._unenriched.clear()
                        self._known.clear()
                        self._latest.clear()
                        self.stats["pid_index_overflow"] += 1
            while len(self._facts) > self.max_entries:
                self._facts.popitem(last=False)
                self.stats["evicted"] += 1
            self.stats["claimed"] += 1
            if observation is not None:
                seq = self._seq
                observation.abandon_claim = lambda: self._abandon(key, seq)
            return True

    def _abandon(self, key: tuple, seq: int) -> None:
        with self._lock:
            fact = self._facts.get(key)
            if fact is None or fact[2] != seq:
                return
            del self._facts[key]
            kind, pid, _ = key[:3]
            for index in (self._unenriched, self._known):
                entry = index.get((kind, pid))
                if entry is not None and entry[1] == seq:
                    del index[(kind, pid)]
            # Keep the observed lifecycle sequence fence even when its downstream delivery failed.
            self.stats["delivery_released"] = self.stats.get("delivery_released", 0) + 1

    def __len__(self) -> int:
        return len(self._facts)

    def snapshot(self) -> dict:
        with self._lock:
            return {**self.stats, "entries": len(self._facts),
                    "pid_index_entries": len(self._unenriched) + len(self._known) + len(self._latest),
                    "pid_index_capacity": self.max_pid_entries,
                    "pid_matching_disabled_for_resource_bound": self._pid_indices_disabled,
                    "suppressed_by_source": dict(self.suppressed_by_source)}

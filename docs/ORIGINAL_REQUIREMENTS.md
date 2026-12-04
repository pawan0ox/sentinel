# Original Requirements (extracted from the reference documents)

Sources (in `reference/`):

- **[CD]** `Sentinel_Platform_Concept_Document_Template.docx` — *Sentinel Platform: Concept & Architecture Overview v1.0*
  (note: supplied as a Word document, not a PDF as the brief states).
- **[RC]** `Sentinel_Runtime_Component_Explanation.pdf` — *Sentinel Runtime v0.1: Component roles and the basic security workflow* (3 pages).

[RC] is the **v0.1 scope** document. [CD] is the **long-term platform vision**. Where they differ in
detail, [RC] governs what v0.1 must do; [CD] governs terminology and direction.

IDs below (`R-xx`) are used in [ARCHITECTURE_MAPPING.md](ARCHITECTURE_MAPPING.md).

## 1. Vision and research question

| ID | Requirement | Source |
|----|-------------|--------|
| R-01 | Shift endpoint security from isolated tools to a **shared, event-driven runtime**: OS events are *collected once*, standardized, enriched with shared context and consumed by all security modules. | CD §1, §2, §5 |
| R-02 | Research hypothesis: *Can an event-driven security runtime with a Unified Security Event Fabric and Shared Security Context provide a more efficient foundation for endpoint security than traditional independent telemetry architectures?* | CD §5 |
| R-03 | Not intended to replace existing EDR products; validate the architecture as a research prototype. | CD §4, §20 |
| R-04 | Expected benefits (performance, detection quality, scalability, developer productivity) are to be **evaluated** during implementation — they are hypotheses, not claims. | CD §16 |

## 2. Architecture and components

| ID | Requirement | Source |
|----|-------------|--------|
| R-10 | Six layers: OS → Sentinel Runtime → USEF → Shared Security Context Engine → Security Services → Management Layer. | CD §8 |
| R-11 | v0.1 flow: Linux → Collectors → Translation/Normalization → Event Schema → USEF → Context + Detection + Storage → Context Graph / Threat Score → Incident → Policy Engine → Response. | RC §12 |
| R-12 | Target OS for v0.1: **Linux**. | RC §1 |
| R-13 | Exactly four collectors initially: **Process, File, Network, USB/System**. | RC §1 |
| R-14 | Use **eBPF where appropriate**, Linux interfaces when eBPF is not convenient. | RC §1 |
| R-15 | Process collector: process creation and parent/child relationships. | RC §1 |
| R-16 | File collector: file access/modification evidence including sensitive-file activity. | RC §1 |
| R-17 | Network collector: network connection events for later correlation. | RC §1 |
| R-18 | USB/System collector: USB and selected system/device events usable in behaviour chains. | RC §1 |
| R-19 | **Event Translation Layer** converts Linux-specific structures to Sentinel events (e.g. Linux process event → `ProcessCreated`), keeping upper layers OS-independent. | RC §2, CD §10 |
| R-20 | **Event schema** fields: Event ID, Timestamp, Event Type, PID, PPID, UID, Process Name, Source, Target, Metadata. Shared contract for USEF, Context, Detection, Storage. | RC §3 |
| R-21 | **USEF**: publish, subscribe, routing, filtering, priority, buffering, multiple consumers; *collect once, consume many*; consumers decoupled from collectors. | RC §4, CD §11 |
| R-22 | New modules subscribe to existing events **without creating additional collectors**. | CD §11 |
| R-23 | **Shared Security Context Engine** with a **Context Graph**; entities Process, File, User, Network, USB Device (CD adds Services, Security Events). | RC §5, CD §12 |
| R-24 | Relationships e.g. `User → owns → Process → modifies → File`, `Process → connects to → Network`. | RC §5 |
| R-25 | Context Engine correlates multiple events into **one contextual incident** showing the full execution chain (example: USB → shell → script → network → sensitive files). | CD §12, RC §5 |
| R-26 | **Detection Engine**: rule-based for v0.1 (ML explicitly not required). | RC §6 |
| R-27 | Example rule 1: *New USB + Command Shell + Network Connection → Suspicious*. | RC §6 |
| R-28 | Example rule 2: *Untrusted Process + Sensitive File Access + Privilege Change → High Risk*. | RC §6 |
| R-29 | **Threat score** weights: USB +10, Suspicious Process +20, Privilege Change +25, Sensitive File Access +20, Suspicious Network +15. | RC §7 |
| R-30 | Bands: 0–24 Normal, 25–49 Suspicious, 50–74 High Risk, 75–100 Critical. | RC §7 |
| R-31 | Score is dynamic, updated as evidence accumulates; considers the execution chain (parent/child, privilege, file behaviour, network, memory access, USB, historical behaviour). | CD §13 |
| R-32 | **Incident Engine**: Events → Correlation → Threat Score → Incident Created. Incident records ID, start/end time, affected process, user, event chain, threat score, severity, confidence, status. | RC §8 |
| R-33 | Incident lifecycle: **Observed → Suspicious → Confirmed → Contained → Resolved**. | RC §8 |
| R-34 | **Policy Engine** v0.1 actions: **ALLOW, LOG, ALERT, BLOCK**. Later: KILL, SUSPEND, QUARANTINE, ISOLATE. | RC §9 |
| R-35 | Policies use full context, e.g. block a shell launched from an unauthorized USB device; prevent a web server from executing admin utilities; suspend ransomware-like processes. | CD §13 |
| R-36 | **Response** is deliberately small and policy-driven in v0.1; performed locally. | RC §10, CD §9 |
| R-37 | **Storage**: SQLite; persistence for events, incidents and runtime state. | RC §11 |
| R-38 | **Plugin Manager** supporting modular security extensions. | CD §10 |
| R-39 | Runtime lifecycle: initialization, collector registration, collection, normalization, context construction, detection, policy enforcement, response execution, state preservation, graceful shutdown or recovery. | CD §10 |
| R-40 | Management layer: dashboards, incident visualization, reporting, local storage, optional cloud sync. | CD §8 |

## 3. Explicitly out of v0.1 scope (long-term vision)

| ID | Item | Source |
|----|------|--------|
| V-01 | Sentinel Cloud (fleet management, multi-endpoint correlation) | CD §17 |
| V-02 | SentinelOS (security-first OS) | CD §17 |
| V-03 | Sentinel SDK & Marketplace (third-party plugins) | CD §14 (TOC), §17 |
| V-04 | Sentinel AI (incident summarisation, anomaly detection) — RC states ML is a possible *later* integration | CD §17, RC scope note |
| V-05 | KILL / SUSPEND / QUARANTINE / ISOLATE responses | RC §9 |

## 4. Ambiguities, gaps and technical challenges found

| # | Observation | How it is handled |
|---|-------------|-------------------|
| A-1 | The concept document's table of contents lists *14. Plugin SDK* and *18. Roadmap*, but the body contains no such sections (numbering jumps; "Comparison" appears as §14). | Plugin SDK treated as future vision (V-03); v0.1 provides the extension *mechanism* (USEF subscription + `Rule` interface). Roadmap written in [IMPLEMENTATION_ROADMAP.md](IMPLEMENTATION_ROADMAP.md). |
| A-2 | Examples cite **PowerShell** and registry modifications (Windows concepts) while v0.1 targets Linux. | Mapped to Linux shells/interpreters (`sh`, `bash`, `python3`, …, plus `pwsh`). Registry has no Linux equivalent; sensitive config files (`/etc/...`) are used instead. |
| A-3 | "Block malicious process **execution**" implies pre-execution prevention, which needs an LSM / eBPF-LSM hook and root. | v0.1 BLOCK = audited decision; in explicit `enforce` mode it suspends (SIGSTOP) an already-running process under strict guards. Pre-exec blocking is planned (eBPF-LSM). |
| A-4 | "Memory access attempts" and "historical behaviour" are scoring factors in CD §13 but no collector provides memory telemetry and no baseline model is defined. | Not implemented; listed as planned. |
| A-5 | File events: inotify (the only unprivileged Linux file-watch API) **does not report the PID/UID** responsible, so `Process → modifies → File` cannot be observed without fanotify (CAP_SYS_ADMIN) or eBPF. | File events carry `attribution: none`. Any process/file link is labelled **temporal** (weak) evidence; no process→file edge is fabricated. |
| A-6 | USB monitoring on the development host: stock WSL2 exposes **no USB bus**. | USB collector implemented against sysfs and unit-tested with a synthetic sysfs tree; reports `unavailable` on WSL2. Needs native Linux or usbipd-win for live data. |
| A-7 | Linking a USB device to a process ("shell launched from an unauthorized USB device") has no direct kernel signal. | SEN-001 uses removable-media paths in exe/cmdline (inferred) and otherwise time order (temporal), and says so in the evidence. |
| A-8 | The weight list has no indicator for mass file modification (ransomware), although CD §13 cites "ransomware-like behaviour". | Added `mass_file_modification: 20` as a documented extension. |
| A-9 | RC says the score "converts accumulated evidence"; it does not define duplicate handling, caps or confidence. | Implemented: per-indicator dedup, cap, optional bounded repeats, optional decay, optional confidence weighting (see ARCHITECTURE.md §Scoring). |
| A-10 | Lifecycle transitions are listed linearly; it is unspecified whether false positives may be resolved early or whether containment can precede confirmation. | Any open state → Resolved (with reason). Suspicious → Contained allowed (containment may precede analyst confirmation). Confirmed is **only** set by a named analyst. |
| A-11 | The efficiency hypothesis (R-02, R-04) needs a baseline of "independent telemetry pipelines" to compare against. | Micro-benchmark exists (`scripts/bench_fabric.py`); comparative experiment is planned (roadmap M3). |

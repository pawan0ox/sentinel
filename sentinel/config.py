"""Validated runtime configuration (YAML -> pydantic models).

All weights and thresholds here are *experimental configuration*, not
validated probabilities. Defaults mirror the original Sentinel plan.
"""
from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProcessCollectorConfig(_Strict):
    enabled: bool = True
    proc_root: str = "/proc"


class ProcessEventsCollectorConfig(_Strict):
    """Phase 3C event-driven process source (Linux proc connector). Disabled by default: enable only after the
    namespace self-test passes on the target host (it reports UNAVAILABLE in WSL2 and containers)."""
    enabled: bool = False
    receive_buffer_bytes: int | None = Field(None, ge=4096, description="SO_RCVBUF; None = kernel default")
    max_queue: int = Field(50_000, ge=100)
    fork_grace_seconds: float = Field(0.25, gt=0, le=10, description="report a fork-only child after this delay")
    recovery_seconds: float = Field(2.0, gt=0, description="loss-free time before DEGRADED returns to RUNNING")
    self_test_timeout_seconds: float = Field(2.0, gt=0, le=30)
    performance_instrumentation: bool = Field(
        False, description="Phase 3D.5 detailed timing histograms / throughput counters (diagnostics 'perf'). Off by "
        "default in the runtime; when off they are reported 'unavailable' (never zero). Loss, queue, lifecycle, "
        "identity, enrichment and health diagnostics are always collected.")


class FileCollectorConfig(_Strict):
    enabled: bool = True
    paths: list[str] = Field(default_factory=lambda: ["/etc", "~/.ssh", "/tmp/sentinel-lab"])
    access_paths: list[str] = Field(default_factory=list, description="Files watched for open() (IN_OPEN)")
    recursive: bool = True
    max_watches: int = Field(2048, ge=1)
    backend: Literal["auto", "fanotify", "inotify"] = Field(
        "auto", description="Prefer fanotify PID attribution and fall back to inotify")


class NetworkCollectorConfig(_Strict):
    enabled: bool = True
    proc_root: str = "/proc"
    protocols: list[Literal["tcp", "tcp6", "udp", "udp6"]] = Field(default_factory=lambda: ["tcp", "tcp6"])


class UsbCollectorConfig(_Strict):
    enabled: bool = True
    sys_root: str = "/sys/bus/usb/devices"


class CollectorsConfig(_Strict):
    poll_interval_seconds: float = Field(0.5, gt=0, le=60)
    process: ProcessCollectorConfig = ProcessCollectorConfig()
    process_events: ProcessEventsCollectorConfig = ProcessEventsCollectorConfig()
    file: FileCollectorConfig = FileCollectorConfig()
    network: NetworkCollectorConfig = NetworkCollectorConfig()
    usb: UsbCollectorConfig = UsbCollectorConfig()


class FabricConfig(_Strict):
    max_buffer: int = Field(10_000, ge=1)
    quarantine_after: int = Field(25, ge=0)


class BehaviourConfig(_Strict):
    enabled: bool = False
    window_seconds: float = Field(60, ge=1, le=300)
    max_facts: int = Field(4096, ge=16, le=32_768)
    max_graph_nodes: int = Field(4096, ge=100, le=20_000)


class ContextConfig(_Strict):
    window_seconds: float = Field(900, gt=0)
    exited_retention_seconds: float = Field(3600, gt=0)
    max_process_nodes: int = Field(20_000, ge=100)


class DetectionConfig(_Strict):
    behaviour: BehaviourConfig = Field(default_factory=BehaviourConfig)
    shells: list[str] = Field(default_factory=lambda: ["sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh", "busybox"])
    interpreters: list[str] = Field(default_factory=lambda: [
        "python", "python3", "perl", "ruby", "php", "node", "pwsh", "powershell", "lua", "tclsh"])
    network_tools: list[str] = Field(default_factory=lambda: ["nc", "ncat", "netcat", "socat", "telnet"])
    server_processes: list[str] = Field(default_factory=lambda: [
        "nginx", "apache2", "httpd", "lighttpd", "mysqld", "mariadbd", "postgres", "php-fpm", "php-fpm8.3", "redis-server",
        "tomcat", "caddy", "gunicorn", "uwsgi"])
    admin_utilities: list[str] = Field(default_factory=lambda: [
        "useradd", "usermod", "userdel", "passwd", "chpasswd", "visudo", "crontab", "iptables", "nft", "systemctl",
        "insmod", "modprobe", "chattr", "setcap", "whoami", "id", "uname", "curl", "wget"])
    expected_privileged: list[str] = Field(default_factory=lambda: [
        "sudo", "su", "pkexec", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "unix_chkpwd", "mount", "umount",
        "fusermount", "fusermount3", "polkit-agent-helper-1", "login", "sshd", "cron", "systemd", "dbus-daemon-launch-helper",
        "ping", "Xorg"])
    untrusted_exec_prefixes: list[str] = Field(default_factory=lambda: [
        "/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "~/Downloads/"])
    removable_media_prefixes: list[str] = Field(default_factory=lambda: ["/media/", "/run/media/"])
    sensitive_paths: list[str] = Field(default_factory=lambda: [
        "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/*",
        "/etc/ssh/sshd_config", "/etc/crontab", "/etc/cron.d/*", "/etc/systemd/system/*", "/etc/ld.so.preload",
        "/root/.ssh/*", "~/.ssh/*", "~/.bashrc", "/tmp/sentinel-lab/sensitive/*"])
    sequence_window_seconds: float = Field(300, gt=0, description="USB -> shell -> network chain window")
    clock_skew_tolerance_seconds: float = Field(
        2.0, ge=0, le=10,
        description="procfs start times (btime, 1 s granularity) vs poll-time observation stamps can disagree by ~1 s + poll interval")
    privilege_file_window_seconds: float = Field(120, gt=0)
    mass_modification_threshold: int = Field(30, ge=2)
    mass_modification_window_seconds: float = Field(10, gt=0)
    service_ancestor_depth: int = Field(4, ge=1, le=32)
    include_loopback_as_external: bool = Field(False, description="Lab mode only: treat 127.0.0.0/8 as external")
    dedup_cooldown_seconds: float = Field(120, ge=0)
    disabled_rules: list[str] = Field(default_factory=list)


class ScoringConfig(_Strict):
    weights: dict[str, float] = Field(default_factory=lambda: {
        "usb_activity": 10, "suspicious_process": 20, "privilege_change": 25,
        "sensitive_file_access": 20, "suspicious_network": 15, "mass_file_modification": 20})
    cap: float = Field(100, gt=0)
    repeat_increment: float = Field(0.0, ge=0, le=1, description="Fraction of weight added per extra distinct occurrence")
    max_repeats: int = Field(3, ge=0)
    decay_half_life_seconds: float | None = Field(None, gt=0, description="None disables decay")
    confidence_weighted: bool = Field(True, description="Scale each contribution by the detection's confidence")
    confidence_floor: float = Field(0.5, ge=0, le=1,
                                    description="factor = floor + (1-floor)*confidence; keeps weak evidence non-zero")
    bands: dict[str, float] = Field(default_factory=lambda: {"normal": 0, "suspicious": 25, "high_risk": 50, "critical": 75})

    @model_validator(mode="after")
    def _bands_ordered(self) -> "ScoringConfig":
        order = ["normal", "suspicious", "high_risk", "critical"]
        if set(self.bands) != set(order) or [self.bands[b] for b in order] != sorted(self.bands[b] for b in order):
            raise ValueError("bands must define normal<=suspicious<=high_risk<=critical")
        return self


class IncidentConfig(_Strict):
    inactivity_close_seconds: float = Field(1800, gt=0, description="Open incident stops accepting new evidence after this idle time")


Action = Literal["ALLOW", "LOG", "ALERT", "BLOCK"]


class PolicyRule(_Strict):
    name: str
    action: Action
    min_band: Literal["normal", "suspicious", "high_risk", "critical"] | None = None
    rule_ids: list[str] | None = None
    process_names: list[str] | None = None
    description: str = ""


class EnforcementConfig(_Strict):
    mode: Literal["audit", "enforce"] = "audit"
    block_method: Literal["sigstop"] = "sigstop"
    protected_pids: list[int] = Field(default_factory=lambda: [1])
    protect_root_processes: bool = True
    allowed_process_names: list[str] = Field(default_factory=list,
                                             description="If non-empty, BLOCK may only act on these names (lab safety)")


class EvidencePolicyConfig(_Strict):
    enabled: bool = False
    review_score: float = Field(25, ge=0, le=100)
    simulation_score: float = Field(50, ge=1, le=100)
    minimum_confidence: float = Field(0.8, ge=0.5, le=1)
    evidence_max_age_seconds: int = Field(60, ge=1, le=300)
    approval_seconds: int = Field(20, ge=1, le=120)
    max_workflows: int = Field(4096, ge=1, le=10_000)
    attempts_per_minute: int = Field(6, ge=1, le=60)

    @model_validator(mode="after")
    def _thresholds(self) -> "EvidencePolicyConfig":
        if self.review_score > self.simulation_score:
            raise ValueError("review score may not exceed the simulation threshold")
        return self


class PolicyConfig(_Strict):
    evidence: EvidencePolicyConfig = Field(default_factory=EvidencePolicyConfig)
    default_action: Action = "LOG"
    rules: list[PolicyRule] = Field(default_factory=lambda: [
        PolicyRule(name="critical-block", action="BLOCK", min_band="critical",
                   description="Critical incidents: request BLOCK (executed only in enforce mode)"),
        PolicyRule(name="high-risk-alert", action="ALERT", min_band="high_risk"),
        PolicyRule(name="suspicious-alert", action="ALERT", min_band="suspicious"),
    ])
    enforcement: EnforcementConfig = EnforcementConfig()

    @model_validator(mode="after")
    def _evidence_audit_only(self) -> "PolicyConfig":
        if self.evidence.enabled and self.enforcement.mode != "audit":
            raise ValueError("evidence policy requires audit mode")
        return self


class StorageConfig(_Strict):
    # Default is on the Linux filesystem: SQLite locking/WAL is unreliable on WSL DrvFs (/mnt/<drive>).
    path: str = "~/.local/share/sentinel/sentinel.db"
    max_events: int = Field(200_000, ge=1000, description="Oldest events beyond this are pruned (incident evidence is kept)")
    store_baseline_events: bool = False


class TpadDatasetConfig(_Strict):
    """Opt-in collection of normalized events for offline TPAD training."""
    enabled: bool = False
    directory: str = "~/.local/share/sentinel/tpad/datasets"
    queue_capacity: int = Field(10_000, ge=1)
    startup_timeout_seconds: float = Field(5.0, gt=0, le=60)
    shutdown_timeout_seconds: float = Field(30.0, gt=0, le=300)


class SyntheticIngressConfig(_Strict):
    """Local-only ingress for explicitly marked synthetic integration events."""
    enabled: bool = False
    socket_path: str = "~/.local/share/sentinel/synthetic-ingress.sock"
    max_event_bytes: int = Field(65_536, ge=1024, le=1_048_576)


class ApiConfig(_Strict):
    host: str = "127.0.0.1"
    port: int = Field(8765, ge=1, le=65535)


class SentinelConfig(_Strict):
    collectors: CollectorsConfig = CollectorsConfig()
    fabric: FabricConfig = FabricConfig()
    context: ContextConfig = ContextConfig()
    detection: DetectionConfig = DetectionConfig()
    scoring: ScoringConfig = ScoringConfig()
    incidents: IncidentConfig = IncidentConfig()
    policy: PolicyConfig = PolicyConfig()
    storage: StorageConfig = StorageConfig()
    api: ApiConfig = ApiConfig()
    tpad_dataset: TpadDatasetConfig = Field(default_factory=TpadDatasetConfig)
    synthetic_ingress: SyntheticIngressConfig = Field(default_factory=SyntheticIngressConfig)

    @model_validator(mode="after")
    def _behaviour_audit_only(self) -> "SentinelConfig":
        if self.detection.behaviour.enabled and self.policy.enforcement.mode != "audit":
            raise ValueError("contextual detection requires audit policy")
        if self.detection.behaviour.enabled and self.detection.behaviour.window_seconds > self.context.window_seconds:
            raise ValueError("behaviour window must fit in the context evidence window")
        if self.policy.evidence.enabled and (self.policy.enforcement.mode != "audit" or not self.detection.behaviour.enabled):
            raise ValueError("evidence policy requires contextual detection and audit mode")
        if self.synthetic_ingress.enabled and self.policy.enforcement.mode != "audit":
            raise ValueError("synthetic ingress requires policy enforcement mode 'audit'")
        return self


def load_config(path: str | Path | None) -> SentinelConfig:
    if path is None:
        return SentinelConfig()
    data = yaml.safe_load(Path(path).read_text()) or {}
    return SentinelConfig.model_validate(data)

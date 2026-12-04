"""USB / System Collector (sysfs polling).

Interface: ``/sys/bus/usb/devices/*`` (entries that have ``idVendor`` are
devices; interface entries are ignored). Each poll diffs the device set.

WSL2 limitation: the default WSL2 kernel exposes no USB bus unless devices are
attached with usbipd-win, so on a stock WSL2 host this collector reports
``unavailable`` rather than producing data. A netlink uevent listener is the
planned event-driven replacement for polling on native Linux.
"""
from __future__ import annotations

from pathlib import Path

from .base import Collector, RawObservation

ATTRS = ("idVendor", "idProduct", "manufacturer", "product", "serial", "bDeviceClass", "busnum", "devnum", "speed")


class UsbCollector(Collector):
    name = "usb"

    def __init__(self, sys_root: str | Path = "/sys/bus/usb/devices", emit_baseline: bool = True) -> None:
        super().__init__()
        self.sys_root = Path(sys_root)
        self.emit_baseline = emit_baseline
        self._prev: dict[str, dict] | None = None

    def availability(self) -> tuple[bool, str]:
        if self.sys_root.is_dir():
            return True, f"sysfs polling at {self.sys_root}"
        return False, f"{self.sys_root} not present (stock WSL2 has no USB bus; use usbipd-win or native Linux)"

    def read_devices(self) -> dict[str, dict]:
        devs: dict[str, dict] = {}
        for entry in self.sys_root.iterdir():
            if ":" in entry.name or not (entry / "idVendor").exists():
                continue
            info = {"sysfs_name": entry.name}
            for a in ATTRS:
                try:
                    info[a] = (entry / a).read_text().strip()
                except OSError:
                    info[a] = None
            devs[entry.name] = info
        return devs

    def _poll(self) -> list[RawObservation]:
        cur = self.read_devices()
        first = self._prev is None
        prev = self._prev or {}
        self._prev = cur
        out = []
        if first:
            if self.emit_baseline:
                out.extend(RawObservation("usb.present", d) for d in cur.values())
            return out
        for name in sorted(cur.keys() - prev.keys()):
            out.append(RawObservation("usb.add", cur[name]))
        for name in sorted(prev.keys() - cur.keys()):
            out.append(RawObservation("usb.remove", prev[name]))
        return out

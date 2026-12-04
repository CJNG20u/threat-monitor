"""Low-overhead system metrics using /proc and read-only service checks."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from . import __version__


def _read(path: str, default: str = "") -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return default


class SystemMetrics:
    def __init__(self) -> None:
        self._last_cpu: Optional[Tuple[int, int]] = None
        self._cached_cpu = 0.0
        self._cached_at = 0.0

    def cpu_percent(self) -> float:
        now = time.monotonic()
        if now - self._cached_at < 1.0 and self._last_cpu is not None:
            return self._cached_cpu
        raw = _read("/proc/stat")
        first = raw.splitlines()[0] if raw else ""
        parts = first.split()
        if len(parts) < 5:
            return self._cached_cpu
        try:
            values = [int(value) for value in parts[1:]]
        except ValueError:
            return self._cached_cpu
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        total = sum(values)
        if self._last_cpu is None:
            self._last_cpu = (total, idle)
            self._cached_cpu = 0.0
            self._cached_at = now
            return 0.0
        total_delta = total - self._last_cpu[0]
        idle_delta = idle - self._last_cpu[1]
        self._last_cpu = (total, idle)
        usage = 0.0 if total_delta <= 0 else (1.0 - idle_delta / total_delta) * 100.0
        self._cached_cpu = max(0.0, min(100.0, round(usage, 1)))
        self._cached_at = now
        return self._cached_cpu

    def memory_percent(self) -> float:
        values: Dict[str, int] = {}
        for line in _read("/proc/meminfo").splitlines():
            if ":" not in line:
                continue
            key, rest = line.split(":", 1)
            try:
                values[key.strip()] = int(rest.strip().split()[0])
            except (IndexError, ValueError):
                continue
        total = values.get("MemTotal", 0)
        available = values.get("MemAvailable", values.get("MemFree", 0))
        if total <= 0:
            return 0.0
        return round(max(0.0, min(100.0, (1.0 - available / total) * 100.0)), 1)

    def disk_percent(self, path: str = "/") -> float:
        try:
            usage = shutil.disk_usage(path)
        except OSError:
            return 0.0
        if usage.total <= 0:
            return 0.0
        return round((usage.used / usage.total) * 100.0, 1)

    def uptime_seconds(self) -> int:
        raw = _read("/proc/uptime").split()
        try:
            return int(float(raw[0]))
        except (IndexError, ValueError):
            return 0

    def process_memory_mb(self) -> float:
        for line in _read("/proc/self/status").splitlines():
            if line.startswith("VmRSS:"):
                try:
                    return round(int(line.split()[1]) / 1024.0, 1)
                except (IndexError, ValueError):
                    return 0.0
        return 0.0

    def os_name(self) -> str:
        for line in _read("/etc/os-release").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')[:128]
        return "Linux"

    def kernel(self) -> str:
        return os.uname().release[:128]

    @staticmethod
    def _unit_active(unit: str) -> Optional[bool]:
        try:
            completed = subprocess.run(
                ["systemctl", "is-active", "--quiet", unit],
                timeout=3,
                check=False,
                capture_output=True,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return None
        return completed.returncode == 0

    def services(self, configured_backend: str = "auto") -> Dict[str, Any]:
        caddy = self._unit_active("caddy.service")
        ssh = self._unit_active("ssh.service")
        if ssh is not True:
            ssh_alt = self._unit_active("sshd.service")
            if ssh_alt is not None:
                ssh = ssh_alt
        backend = configured_backend if configured_backend != "auto" else "netfilter"
        if configured_backend == "auto":
            for unit, name in (
                ("ufw.service", "ufw"),
                ("nftables.service", "nftables"),
                ("iptables.service", "iptables"),
            ):
                if self._unit_active(unit):
                    backend = name
                    break
        firewall_active = False
        for unit in ("ufw.service", "nftables.service", "iptables.service"):
            if self._unit_active(unit):
                firewall_active = True
                break
        if configured_backend != "auto" and self._unit_active(f"{configured_backend}.service"):
            firewall_active = True
        return {
            "caddy": "active" if caddy else ("degraded" if caddy is None else "inactive"),
            "firewall": "active" if firewall_active else "inactive",
            "firewallBackend": backend,
            "sshMonitor": "active" if ssh else "inactive",
            "mtlsEnabled": False,
        }

    def heartbeat_payload(self, configured_backend: str = "auto", queue_depth: int = 0) -> Dict[str, Any]:
        return {
            "agent_version": __version__,
            "hostname": os.uname().nodename,
            "os": self.os_name(),
            "kernel": self.kernel(),
            "uptime_seconds": self.uptime_seconds(),
            "cpu_usage": self.cpu_percent(),
            "ram_usage": self.memory_percent(),
            "disk_usage": self.disk_percent("/"),
            "services": self.services(configured_backend),
            "queue_depth": queue_depth,
        }

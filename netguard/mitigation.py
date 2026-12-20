"""Active Security Mitigation: IP blocking (Signature blocklist + Linux iptables) and Auto-Block."""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
import sys
import threading
from datetime import datetime, timezone
from typing import Any, Optional

from netguard.models import AlertEvent, AlertStatus, FlowEvent, Severity, SignatureRule
from netguard.storage import Storage


def _block_rule_id(ip: str) -> str:
    return f"block_{ip.replace(':', '_').replace('.', '_')}"


def _apply_os_firewall(ip: str, action: str) -> tuple[bool, str]:
    """Applies or removes a Linux iptables DROP rule when running with NET_ADMIN."""
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return False, "Loopback IP excluded from OS firewall DROP (software block rule active)"

    if not sys.platform.startswith("linux"):
        return False, "Software blocklist active (OS iptables runs in Linux/Docker container)"

    cmd_bin = shutil.which("ip6tables" if addr.version == 6 else "iptables")
    if not cmd_bin:
        return False, "iptables binary not found (software blocklist active)"

    try:
        if action == "add":
            check = subprocess.run(
                [cmd_bin, "-C", "INPUT", "-s", ip, "-j", "DROP"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if check.returncode == 0:
                return True, f"{cmd_bin} INPUT DROP rule already active"
            add = subprocess.run(
                [cmd_bin, "-A", "INPUT", "-s", ip, "-j", "DROP"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if add.returncode == 0:
                return True, f"{cmd_bin} INPUT DROP rule applied"
            return False, f"{cmd_bin} failed: {add.stderr.strip() or 'permission denied'}"

        if action == "delete":
            rem = subprocess.run(
                [cmd_bin, "-D", "INPUT", "-s", ip, "-j", "DROP"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if rem.returncode == 0:
                return True, f"{cmd_bin} INPUT DROP rule removed"
            return False, rem.stderr.strip() or "Rule not present in iptables"
    except Exception as exc:
        return False, f"Firewall error: {exc}"

    return False, "Unknown firewall action"


class IPBlocker:
    """Manages active IP blocking, OS firewall drops, and automatic threat mitigation."""

    def __init__(self, storage: Storage) -> None:
        self.storage = storage
        self._lock = threading.Lock()
        self._auto_block = False
        self._blocked: dict[str, dict[str, Any]] = {}

    @property
    def auto_block(self) -> bool:
        with self._lock:
            return self._auto_block

    def set_auto_block(self, enabled: bool) -> bool:
        with self._lock:
            self._auto_block = bool(enabled)
            return self._auto_block

    def list_blocked(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._blocked.values())

    def block_ip(
        self,
        ip: str,
        reason: str = "Blocked by SOC analyst",
        alert_id: Optional[str] = None,
    ) -> dict[str, Any]:
        addr = ipaddress.ip_address(ip.strip())
        clean_ip = str(addr)
        rule_id = _block_rule_id(clean_ip)

        rule = SignatureRule(
            id=rule_id,
            name=f"Active Block: {clean_ip}",
            enabled=True,
            severity=Severity.CRITICAL,
            blocked_ips=[clean_ip],
            description=reason,
        )
        self.storage.upsert_rule(rule)

        fw_applied, fw_note = _apply_os_firewall(clean_ip, "add")

        alert_resolved = False
        if alert_id:
            updated = self.storage.update_alert_status(alert_id, AlertStatus.RESOLVED)
            alert_resolved = updated is not None

        record = {
            "ip": clean_ip,
            "rule_id": rule_id,
            "reason": reason,
            "blocked_at": datetime.now(timezone.utc).isoformat(),
            "firewall_applied": fw_applied,
            "firewall_note": fw_note,
            "alert_resolved": alert_resolved,
        }
        with self._lock:
            self._blocked[clean_ip] = record
        return record

    def unblock_ip(self, ip: str) -> dict[str, Any]:
        addr = ipaddress.ip_address(ip.strip())
        clean_ip = str(addr)
        rule_id = _block_rule_id(clean_ip)

        deleted_rule = self.storage.delete_rule(rule_id)
        fw_removed, fw_note = _apply_os_firewall(clean_ip, "delete")

        with self._lock:
            existed = self._blocked.pop(clean_ip, None) is not None

        return {
            "ip": clean_ip,
            "unblocked": existed or deleted_rule or fw_removed,
            "firewall_note": fw_note,
        }

    def on_engine_events(self, _flow: FlowEvent, alerts: list[AlertEvent]) -> None:
        if not self.auto_block or not alerts:
            return
        for alert in alerts:
            if alert.severity not in (Severity.CRITICAL, Severity.HIGH):
                continue
            try:
                addr = ipaddress.ip_address(alert.src_ip)
            except ValueError:
                continue
            if addr.is_loopback:
                continue
            self.block_ip(
                str(addr),
                reason=f"Auto-blocked on {alert.detector.value}: {alert.summary[:90]}",
                alert_id=alert.id,
            )

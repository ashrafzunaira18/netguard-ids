"""Thread-safe SQLite persistence for flows, alerts, and signature rules."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from netguard.models import (
    AlertEvent,
    AlertStatus,
    DetectorType,
    FlowEvent,
    Protocol,
    Severity,
    SignatureRule,
    SourceType,
)

DEFAULT_RULES: list[SignatureRule] = [
    SignatureRule(
        id="rule_c2_blacklisted_ips",
        name="Known Malicious / C2 IPs",
        enabled=True,
        severity=Severity.CRITICAL,
        blocked_ips=["185.220.101.42", "45.155.205.99", "198.51.100.66"],
        risky_ports=[],
        payload_patterns=[],
        description="Blocks and alerts on traffic to or from known threat-intel C2 IP addresses.",
    ),
    SignatureRule(
        id="rule_high_risk_ports",
        name="High-Risk & Legacy Ports",
        enabled=True,
        severity=Severity.HIGH,
        blocked_ips=[],
        risky_ports=[23, 4444, 5555, 6667, 31337],
        payload_patterns=[],
        description="Flags Telnet (23), Metasploit default (4444), backdoor/IRC C2 ports.",
    ),
    SignatureRule(
        id="rule_payload_injection",
        name="Suspicious Payload Signatures",
        enabled=True,
        severity=Severity.CRITICAL,
        blocked_ips=[],
        risky_ports=[],
        payload_patterns=[
            r"(?i)(union\s+select|or\s+1=1|drop\s+table)",
            r"(?i)(/bin/sh|powershell\s+-enc|cmd\.exe\s+/c)",
            r"(?i)(<script>|javascript:)",
            r"(?i)(sqlmap|nikto|masscan|nmap)",
        ],
        description="Detects SQL injection, reverse shell commands, XSS, and scanner user-agents in payloads.",
    ),
]


class Storage:
    """Thread-safe SQLite store for NetGuard IDS."""

    def __init__(self, db_path: str | Path = "netguard.db") -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._seed_default_rules()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                PRAGMA journal_mode=WAL;

                CREATE TABLE IF NOT EXISTS flows (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    src_port INTEGER NOT NULL,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    state TEXT NOT NULL,
                    bytes_sent INTEGER NOT NULL DEFAULT 0,
                    bytes_recv INTEGER NOT NULL DEFAULT 0,
                    packet_count INTEGER NOT NULL DEFAULT 1,
                    process_name TEXT,
                    pid INTEGER,
                    source_type TEXT NOT NULL,
                    payload_preview TEXT,
                    flagged INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_flows_pair ON flows(src_ip, dst_ip);

                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    detector TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER,
                    protocol TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open'
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

                CREATE TABLE IF NOT EXISTS rules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    severity TEXT NOT NULL,
                    blocked_ips_json TEXT NOT NULL,
                    risky_ports_json TEXT NOT NULL,
                    payload_patterns_json TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT ''
                );
                """
            )
            self._conn.commit()

    def _seed_default_rules(self) -> None:
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0]
            if count == 0:
                for rule in DEFAULT_RULES:
                    self.upsert_rule(rule)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ── Flows ────────────────────────────────────────────────────────────────

    def save_flow(self, flow: FlowEvent) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO flows (
                    id, timestamp, src_ip, src_port, dst_ip, dst_port,
                    protocol, state, bytes_sent, bytes_recv, packet_count,
                    process_name, pid, source_type, payload_preview, flagged
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    flow.id,
                    flow.timestamp.isoformat(),
                    flow.src_ip,
                    flow.src_port,
                    flow.dst_ip,
                    flow.dst_port,
                    flow.protocol.value,
                    flow.state,
                    flow.bytes_sent,
                    flow.bytes_recv,
                    flow.packet_count,
                    flow.process_name,
                    flow.pid,
                    flow.source_type.value,
                    flow.payload_preview,
                    1 if flow.flagged else 0,
                ),
            )
            self._conn.commit()

    def list_flows(
        self,
        limit: int = 100,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        protocol: Optional[str] = None,
        port: Optional[int] = None,
        flagged_only: bool = False,
    ) -> list[FlowEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if src_ip:
            clauses.append("src_ip LIKE ?")
            params.append(f"%{src_ip}%")
        if dst_ip:
            clauses.append("dst_ip LIKE ?")
            params.append(f"%{dst_ip}%")
        if protocol:
            clauses.append("protocol = ?")
            params.append(protocol.upper())
        if port is not None:
            clauses.append("(src_port = ? OR dst_port = ?)")
            params.extend([port, port])
        if flagged_only:
            clauses.append("flagged = 1")

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM flows {where} ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_flow(r) for r in rows]

    @staticmethod
    def _row_to_flow(row: sqlite3.Row) -> FlowEvent:
        return FlowEvent(
            id=row["id"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            src_ip=row["src_ip"],
            src_port=row["src_port"],
            dst_ip=row["dst_ip"],
            dst_port=row["dst_port"],
            protocol=Protocol(row["protocol"]),
            state=row["state"],
            bytes_sent=row["bytes_sent"],
            bytes_recv=row["bytes_recv"],
            packet_count=row["packet_count"],
            process_name=row["process_name"],
            pid=row["pid"],
            source_type=SourceType(row["source_type"]),
            payload_preview=row["payload_preview"],
            flagged=bool(row["flagged"]),
        )

    # ── Alerts ───────────────────────────────────────────────────────────────

    def save_alert(self, alert: AlertEvent) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO alerts (
                    id, timestamp, rule_id, detector, severity,
                    src_ip, dst_ip, dst_port, protocol, summary,
                    details_json, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.id,
                    alert.timestamp.isoformat(),
                    alert.rule_id,
                    alert.detector.value,
                    alert.severity.value,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.dst_port,
                    alert.protocol.value,
                    alert.summary,
                    json.dumps(alert.details),
                    alert.status.value,
                ),
            )
            self._conn.commit()

    def list_alerts(
        self,
        limit: int = 100,
        severity: Optional[str] = None,
        detector: Optional[str] = None,
        status: Optional[str] = None,
    ) -> list[AlertEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if detector:
            clauses.append("detector = ?")
            params.append(detector.lower())
        if status:
            clauses.append("status = ?")
            params.append(status.lower())

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM alerts {where} ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def update_alert_status(
        self, alert_id: str, status: AlertStatus
    ) -> Optional[AlertEvent]:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET status = ? WHERE id = ?",
                (status.value, alert_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            return self._row_to_alert(row) if row else None

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> AlertEvent:
        return AlertEvent(
            id=row["id"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            rule_id=row["rule_id"],
            detector=DetectorType(row["detector"]),
            severity=Severity(row["severity"]),
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            dst_port=row["dst_port"],
            protocol=Protocol(row["protocol"]),
            summary=row["summary"],
            details=json.loads(row["details_json"]),
            status=AlertStatus(row["status"]),
        )

    # ── Rules ────────────────────────────────────────────────────────────────

    def upsert_rule(self, rule: SignatureRule) -> SignatureRule:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO rules (
                    id, name, enabled, severity,
                    blocked_ips_json, risky_ports_json, payload_patterns_json, description
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule.id,
                    rule.name,
                    1 if rule.enabled else 0,
                    rule.severity.value,
                    json.dumps(rule.blocked_ips),
                    json.dumps(rule.risky_ports),
                    json.dumps(rule.payload_patterns),
                    rule.description,
                ),
            )
            self._conn.commit()
        return rule

    def list_rules(self, enabled_only: bool = False) -> list[SignatureRule]:
        sql = "SELECT * FROM rules"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY name ASC"
        with self._lock:
            rows = self._conn.execute(sql).fetchall()
        return [self._row_to_rule(r) for r in rows]

    def get_rule(self, rule_id: str) -> Optional[SignatureRule]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM rules WHERE id = ?", (rule_id,)
            ).fetchone()
        return self._row_to_rule(row) if row else None

    def delete_rule(self, rule_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
            self._conn.commit()
            return cur.rowcount > 0

    @staticmethod
    def _row_to_rule(row: sqlite3.Row) -> SignatureRule:
        return SignatureRule(
            id=row["id"],
            name=row["name"],
            enabled=bool(row["enabled"]),
            severity=Severity(row["severity"]),
            blocked_ips=json.loads(row["blocked_ips_json"]),
            risky_ports=json.loads(row["risky_ports_json"]),
            payload_patterns=json.loads(row["payload_patterns_json"]),
            description=row["description"],
        )

    # ── Stats & Aggregations ─────────────────────────────────────────────────

    def get_stats(self, window_minutes: int = 60) -> dict[str, Any]:
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=window_minutes)).isoformat()
        with self._lock:
            total_flows = self._conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
            flagged_flows = self._conn.execute(
                "SELECT COUNT(*) FROM flows WHERE flagged = 1"
            ).fetchone()[0]
            unique_pairs = self._conn.execute(
                "SELECT COUNT(*) FROM (SELECT DISTINCT src_ip, dst_ip FROM flows WHERE timestamp >= ?)",
                (cutoff,),
            ).fetchone()[0]

            severity_rows = self._conn.execute(
                "SELECT severity, COUNT(*) as cnt FROM alerts WHERE status = 'open' GROUP BY severity"
            ).fetchall()
            open_alerts_by_severity = {r["severity"]: r["cnt"] for r in severity_rows}
            total_open_alerts = sum(open_alerts_by_severity.values())

            proto_rows = self._conn.execute(
                "SELECT protocol, COUNT(*) as cnt FROM flows GROUP BY protocol"
            ).fetchall()
            protocol_breakdown = {r["protocol"]: r["cnt"] for r in proto_rows}

            top_pair_rows = self._conn.execute(
                """
                SELECT src_ip, dst_ip, COUNT(*) as flow_count,
                       SUM(packet_count) as packets,
                       SUM(flagged) as flagged_count,
                       MAX(timestamp) as last_seen
                FROM flows
                GROUP BY src_ip, dst_ip
                ORDER BY flow_count DESC
                LIMIT 12
                """
            ).fetchall()
            top_pairs = [
                {
                    "src_ip": r["src_ip"],
                    "dst_ip": r["dst_ip"],
                    "flow_count": r["flow_count"],
                    "packets": r["packets"] or 0,
                    "flagged_count": r["flagged_count"] or 0,
                    "last_seen": r["last_seen"],
                }
                for r in top_pair_rows
            ]

        return {
            "total_flows": total_flows,
            "flagged_flows": flagged_flows,
            "active_pairs": unique_pairs,
            "total_open_alerts": total_open_alerts,
            "open_alerts_by_severity": open_alerts_by_severity,
            "protocol_breakdown": protocol_breakdown,
            "top_pairs": top_pairs,
        }

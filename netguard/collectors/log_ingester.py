"""Ingests Suricata (eve.json) and Zeek (notice.log) alerts into NetGuard IDS."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Optional

from netguard.engine import DetectionEngine
from netguard.models import AlertEvent, DetectorType, Protocol, Severity


def _parse_ts(val: Any) -> datetime:
    if isinstance(val, (int, float)):
        return datetime.fromtimestamp(float(val), tz=timezone.utc)
    if isinstance(val, str):
        try:
            # Handle Zeek epoch strings or ISO8601
            if val.replace(".", "", 1).isdigit():
                return datetime.fromtimestamp(float(val), tz=timezone.utc)
            return datetime.fromisoformat(val.replace("Z", "+00:00"))
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _parse_proto(val: Optional[str]) -> Protocol:
    if not val:
        return Protocol.TCP
    up = val.strip().upper()
    if up in ("TCP", "UDP", "ICMP"):
        return Protocol(up)
    return Protocol.OTHER


def _suricata_severity(sev_num: Any) -> Severity:
    try:
        n = int(sev_num)
    except (TypeError, ValueError):
        return Severity.MEDIUM
    if n <= 1:
        return Severity.CRITICAL
    if n == 2:
        return Severity.HIGH
    if n == 3:
        return Severity.MEDIUM
    return Severity.LOW


def parse_suricata_eve_line(line: str) -> Optional[AlertEvent]:
    """Parses one JSON line from Suricata eve.json if event_type == 'alert'."""
    line = line.strip()
    if not line:
        return None
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None

    if obj.get("event_type") != "alert":
        return None

    alert_info = obj.get("alert") or {}
    sig = alert_info.get("signature") or "Suricata Alert"
    sid = alert_info.get("signature_id")
    category = alert_info.get("category") or ""

    return AlertEvent(
        timestamp=_parse_ts(obj.get("timestamp")),
        rule_id=f"suricata_sid_{sid}" if sid is not None else "suricata_alert",
        detector=DetectorType.SURICATA,
        severity=_suricata_severity(alert_info.get("severity")),
        src_ip=str(obj.get("src_ip") or "0.0.0.0"),
        dst_ip=str(obj.get("dest_ip") or "0.0.0.0"),
        dst_port=obj.get("dest_port"),
        protocol=_parse_proto(obj.get("proto")),
        summary=f"[Suricata] {sig}",
        details={
            "source": "suricata_eve",
            "signature_id": sid,
            "category": category,
            "src_port": obj.get("src_port"),
        },
    )


def parse_zeek_notice_lines(content: str) -> list[AlertEvent]:
    """Parses Zeek notice.log TSV content into AlertEvents."""
    alerts: list[AlertEvent] = []
    fields: list[str] = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "fuid", "file_mime_type", "file_desc", "proto", "note", "msg",
    ]

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#fields"):
            parts = line.split("\t")[1:]
            if parts:
                fields = parts
            continue
        if line.startswith("#"):
            continue

        cols = line.split("\t")
        row = {fields[i]: cols[i] for i in range(min(len(fields), len(cols)))}
        note = row.get("note", "Zeek::Notice")
        msg = row.get("msg", note)
        if note == "-" and msg == "-":
            continue

        src_ip = row.get("src") if row.get("src") not in (None, "-") else row.get("id.orig_h", "0.0.0.0")
        dst_ip = row.get("dst") if row.get("dst") not in (None, "-") else row.get("id.resp_h", "0.0.0.0")
        if src_ip == "-":
            src_ip = "0.0.0.0"
        if dst_ip == "-":
            dst_ip = "0.0.0.0"

        dst_port: Optional[int] = None
        raw_dport = row.get("id.resp_p") or row.get("p")
        if raw_dport and raw_dport != "-":
            try:
                dst_port = int(raw_dport)
            except ValueError:
                dst_port = None

        note_lower = note.lower()
        if "sqli" in note_lower or "exploit" in note_lower:
            sev = Severity.CRITICAL
        elif "scan" in note_lower or "brute" in note_lower or "password" in note_lower:
            sev = Severity.HIGH
        else:
            sev = Severity.MEDIUM

        alerts.append(
            AlertEvent(
                timestamp=_parse_ts(row.get("ts")),
                rule_id=f"zeek_{note.replace('::', '_').lower()}",
                detector=DetectorType.ZEEK,
                severity=sev,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=_parse_proto(row.get("proto")),
                summary=f"[Zeek {note}] {msg}",
                details={"source": "zeek_notice", "note": note, "uid": row.get("uid")},
            )
        )

    return alerts


class LogIngester:
    """Persists and broadcasts alerts parsed from external IDS logs (Suricata / Zeek)."""

    def __init__(self, engine: DetectionEngine) -> None:
        self.engine = engine

    def ingest_suricata_eve(self, content: str) -> dict[str, int]:
        alerts_ingested = 0
        lines_read = 0
        for line in content.splitlines():
            if not line.strip():
                continue
            lines_read += 1
            alert = parse_suricata_eve_line(line)
            if alert:
                self.engine.storage.save_alert(alert)
                self.engine._broadcast({"type": "alert", "data": alert.model_dump(mode="json")})
                alerts_ingested += 1
        return {"lines_read": lines_read, "alerts_ingested": alerts_ingested}

    def ingest_zeek_notice(self, content: str) -> dict[str, int]:
        alerts = parse_zeek_notice_lines(content)
        for alert in alerts:
            self.engine.storage.save_alert(alert)
            self.engine._broadcast({"type": "alert", "data": alert.model_dump(mode="json")})
        return {"alerts_ingested": len(alerts)}

"""PCAP file replay and raw packet parser using Scapy."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from scapy.all import (  # type: ignore
    ICMP,
    IP,
    IPv6,
    AsyncSniffer,
    Raw,
    TCP,
    UDP,
    conf,
    get_if_list,
    rdpcap,
    wrpcap,
)

from netguard.engine import DetectionEngine
from netguard.models import FlowEvent, Protocol, SourceType

_TCP_FLAG_NAMES = {
    "S": "SYN",
    "SA": "SYN_ACK",
    "A": "ESTABLISHED",
    "FA": "FIN_WAIT",
    "F": "FIN",
    "R": "RST",
    "RA": "RST_ACK",
    "PA": "ESTABLISHED",
}


def _decode_tcp_flags(flags_obj: Any) -> str:
    flag_str = str(flags_obj)
    return _TCP_FLAG_NAMES.get(flag_str, f"TCP_{flag_str}")


def _extract_payload(pkt: Any, max_len: int = 240) -> str | None:
    if not pkt.haslayer(Raw):
        return None
    raw_bytes = bytes(pkt[Raw].load)
    if not raw_bytes:
        return None
    text = raw_bytes[:max_len].decode("utf-8", errors="replace").strip()
    return text or None


class PcapCollector:
    """Reads .pcap / .pcapng files and emits source -> destination FlowEvents."""

    def __init__(self, engine: DetectionEngine) -> None:
        self.engine = engine

    def replay_file(self, pcap_path: str | Path) -> dict[str, int]:
        path = Path(pcap_path)
        if not path.exists():
            raise FileNotFoundError(f"PCAP file not found: {path}")

        packets = rdpcap(str(path))
        packets_read = len(packets)
        flows_processed = 0
        alerts_triggered = 0

        for pkt in packets:
            flow = packet_to_flow(pkt, source_type=SourceType.PCAP)
            if not flow:
                continue
            alerts = self.engine.process_flow(flow)
            flows_processed += 1
            alerts_triggered += len(alerts)

        return {
            "packets_read": packets_read,
            "flows_processed": flows_processed,
            "alerts_triggered": alerts_triggered,
        }


def packet_to_flow(pkt: Any, source_type: SourceType = SourceType.PCAP) -> Optional[FlowEvent]:
    """Converts a Scapy packet into a FlowEvent, or None if not IP/IPv6."""
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
    else:
        return None

    src_port = 0
    dst_port = 0
    proto = Protocol.OTHER
    state = "STATELESS"

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        proto = Protocol.TCP
        state = _decode_tcp_flags(tcp.flags)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        proto = Protocol.UDP
        state = "UDP"
    elif pkt.haslayer(ICMP):
        proto = Protocol.ICMP
        state = "ICMP"

    ts = datetime.fromtimestamp(float(getattr(pkt, "time", datetime.now(timezone.utc).timestamp())), tz=timezone.utc)
    payload = _extract_payload(pkt)

    return FlowEvent(
        timestamp=ts,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=proto,
        state=state,
        bytes_sent=len(pkt),
        packet_count=1,
        source_type=source_type,
        payload_preview=payload,
    )


def has_libpcap() -> bool:
    """Returns True if live packet sniffing is supported (Npcap on Windows, AF_PACKET/libpcap on Linux)."""
    if getattr(conf, "use_pcap", False) or getattr(conf, "use_npcap", False):
        return True
    if os.name != "nt":
        return True
    return False


class LivePacketSniffer:
    """Sniffs live packets from a network interface using Scapy AsyncSniffer (requires Npcap/libpcap)."""

    def __init__(self, engine: DetectionEngine, iface: Optional[str] = None) -> None:
        self.engine = engine
        self.iface = iface
        self._sniffer: Optional[AsyncSniffer] = None
        self._running = False
        self._last_error: Optional[str] = None

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def last_error(self) -> Optional[str]:
        return self._last_error

    @staticmethod
    def list_interfaces() -> list[str]:
        try:
            return [str(i) for i in get_if_list()]
        except Exception:
            return []

    def _on_packet(self, pkt: Any) -> None:
        flow = packet_to_flow(pkt, source_type=SourceType.PCAP)
        if not flow:
            return
        # Exclude NetGuard's own dashboard/WebSocket management traffic on ports 8000/8001
        if flow.src_port in (8000, 8001) or flow.dst_port in (8000, 8001):
            p = (flow.payload_preview or "").lower()
            if not any(k in p for k in ("union", "select", "<script", "sqlmap", "drop table", "/bin/sh")):
                return
        self.engine.process_flow(flow)

    @staticmethod
    def default_interfaces() -> list[str]:
        ifaces = LivePacketSniffer.list_interfaces()
        selected: list[str] = []
        default_if = str(conf.iface) if getattr(conf, "iface", None) else None
        if default_if and default_if in ifaces:
            selected.append(default_if)
        for cand in ifaces:
            if "loopback" in cand.lower() or cand == "lo":
                if cand not in selected:
                    selected.append(cand)
        return selected or ifaces[:1]

    def start(self, iface: Optional[str] = None) -> None:
        if self._running:
            return
        target_iface: Any = iface or self.iface or self.default_interfaces()
        if isinstance(target_iface, list) and len(target_iface) == 1:
            target_iface = target_iface[0]
        try:
            self._sniffer = AsyncSniffer(
                iface=target_iface,
                prn=self._on_packet,
                store=False,
            )
            self._sniffer.start()
            self._running = True
            self._last_error = None
        except Exception as exc:
            self._running = False
            self._sniffer = None
            self._last_error = str(exc)
            raise RuntimeError(
                f"Live packet sniffing unavailable ({exc}). "
                "On Windows install Npcap (https://npcap.com/#download); on Linux run with sudo or NET_RAW."
            ) from exc

    def stop(self) -> None:
        self._running = False
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None


def generate_sample_pcap(output_path: str | Path) -> Path:
    """Creates a small sample .pcap containing a port scan and an HTTP SQLi packet."""
    pkts = []
    for port in [21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 8080]:
        pkts.append(IP(src="203.0.113.55", dst="10.0.1.15") / TCP(sport=51000 + port, dport=port, flags="S"))
    pkts.append(
        IP(src="203.0.113.88", dst="10.0.2.25")
        / TCP(sport=49200, dport=80, flags="PA")
        / Raw(load=b"GET /login?user=admin' UNION SELECT * FROM users-- HTTP/1.1\r\nHost: victim\r\n\r\n")
    )
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(out), pkts)
    return out

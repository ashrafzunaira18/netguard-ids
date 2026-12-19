"""OS-level active source-to-destination socket collector using psutil."""

from __future__ import annotations

import socket
import threading
import time
from typing import Optional

import psutil

from netguard.engine import DetectionEngine
from netguard.models import FlowEvent, Protocol, SourceType


class OSConnectionMonitor:
    """Polls active OS TCP/UDP sockets and emits source -> destination FlowEvents."""

    def __init__(
        self,
        engine: DetectionEngine,
        poll_interval: float = 2.0,
        include_loopback: bool = False,
    ) -> None:
        self.engine = engine
        self.poll_interval = poll_interval
        self.include_loopback = include_loopback
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._seen: dict[tuple[str, int, str, int, str], str] = {}
        self._pid_cache: dict[int, str] = {}

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="os-monitor")
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None

    def _resolve_process(self, pid: Optional[int]) -> Optional[str]:
        if not pid:
            return None
        if pid in self._pid_cache:
            return self._pid_cache[pid]
        try:
            name = psutil.Process(pid).name()
            if len(self._pid_cache) > 512:
                self._pid_cache.clear()
            self._pid_cache[pid] = name
            return name
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None

    def poll_once(self) -> list[FlowEvent]:
        """Collects a snapshot of new/changed active connections and feeds them to the engine."""
        emitted: list[FlowEvent] = []
        current_keys: dict[tuple[str, int, str, int, str], str] = {}

        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            return emitted

        for conn in conns:
            if not conn.laddr or not conn.raddr:
                continue

            src_ip = conn.laddr.ip
            src_port = conn.laddr.port
            dst_ip = conn.raddr.ip
            dst_port = conn.raddr.port

            if not self.include_loopback and (
                src_ip in ("127.0.0.1", "::1") and dst_ip in ("127.0.0.1", "::1")
            ):
                continue

            proto = (
                Protocol.TCP
                if conn.type == socket.SOCK_STREAM
                else Protocol.UDP
                if conn.type == socket.SOCK_DGRAM
                else Protocol.OTHER
            )
            state = conn.status or "NONE"
            key = (src_ip, src_port, dst_ip, dst_port, proto.value)
            current_keys[key] = state

            if self._seen.get(key) == state:
                continue

            proc_name = self._resolve_process(conn.pid)
            flow = FlowEvent(
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=proto,
                state=state,
                process_name=proc_name,
                pid=conn.pid,
                source_type=SourceType.OS_MONITOR,
            )
            self.engine.process_flow(flow)
            emitted.append(flow)

        self._seen = current_keys
        return emitted

    def _run_loop(self) -> None:
        while self._running:
            self.poll_once()
            time.sleep(self.poll_interval)

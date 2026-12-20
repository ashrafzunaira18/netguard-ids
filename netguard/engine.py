"""Core Detection Engine orchestrating flow ingestion, detectors, persistence, and live subscribers."""

from __future__ import annotations

import asyncio
import threading
from typing import Any, Callable, Optional

from netguard.detectors import (
    AlertCorrelator,
    AnomalyDetector,
    PortScanDetector,
    RateFloodDetector,
    SignatureDetector,
)
from netguard.models import AlertEvent, DetectorConfig, FlowEvent
from netguard.storage import Storage


class DetectionEngine:
    """Processes source-to-destination FlowEvents through all detectors and notifies subscribers."""

    def __init__(
        self,
        storage: Storage,
        config: Optional[DetectorConfig] = None,
    ) -> None:
        self.storage = storage
        self.config = config or DetectorConfig()
        self.port_scan = PortScanDetector(self.config)
        self.rate_flood = RateFloodDetector(self.config)
        self.signatures = SignatureDetector(
            rules_provider=lambda: self.storage.list_rules(enabled_only=True)
        )
        self.anomaly = AnomalyDetector(self.config)
        self.correlator = AlertCorrelator(self.config)

        self._sub_lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = []
        self._sync_listeners: list[Callable[[FlowEvent, list[AlertEvent]], None]] = []

    def subscribe_async(
        self, loop: asyncio.AbstractEventLoop
    ) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=500)
        with self._sub_lock:
            self._subscribers.append((loop, queue))
        return queue

    def unsubscribe_async(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._sub_lock:
            self._subscribers = [
                (lp, q) for lp, q in self._subscribers if q is not queue
            ]

    def add_sync_listener(
        self, fn: Callable[[FlowEvent, list[AlertEvent]], None]
    ) -> None:
        with self._sub_lock:
            self._sync_listeners.append(fn)

    def _broadcast(self, message: dict[str, Any]) -> None:
        with self._sub_lock:
            subs = list(self._subscribers)
        for loop, queue in subs:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(self._safe_put, queue, message)
            except RuntimeError:
                pass

    @staticmethod
    def _safe_put(queue: asyncio.Queue[dict[str, Any]], msg: dict[str, Any]) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(msg)
        except asyncio.QueueFull:
            pass

    def process_flow(self, flow: FlowEvent) -> list[AlertEvent]:
        """Run all detectors on a FlowEvent, persist flow + alerts, and broadcast live events."""
        alerts: list[AlertEvent] = []
        alerts.extend(self.port_scan.inspect(flow))
        alerts.extend(self.rate_flood.inspect(flow))
        alerts.extend(self.signatures.inspect(flow))

        if self.anomaly.is_trained:
            alerts.extend(self.anomaly.inspect(flow))
        elif not alerts:
            self.anomaly.observe_baseline(flow)

        if alerts:
            alerts.extend(self.correlator.correlate(alerts))
            flow.flagged = True

        self.storage.save_flow(flow)
        for alert in alerts:
            self.storage.save_alert(alert)

        self._broadcast({"type": "flow", "data": flow.model_dump(mode="json")})
        for alert in alerts:
            self._broadcast({"type": "alert", "data": alert.model_dump(mode="json")})

        with self._sub_lock:
            listeners = list(self._sync_listeners)
        for fn in listeners:
            try:
                fn(flow, alerts)
            except Exception:
                pass

        return alerts

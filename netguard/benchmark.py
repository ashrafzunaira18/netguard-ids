"""Benchmark & evaluation suite: Precision, Recall, F1 Score, and Detection Latency."""

from __future__ import annotations

import time
from typing import Any

from netguard.collectors.simulator import SCENARIOS, TrafficSimulator
from netguard.engine import DetectionEngine
from netguard.models import FlowEvent, Protocol, SourceType
from netguard.storage import Storage


def run_benchmark(normal_flows_count: int = 30) -> dict[str, Any]:
    """Runs labeled normal and attack scenarios through an isolated engine and computes metrics."""
    storage = Storage(":memory:")
    engine = DetectionEngine(storage)
    sim = TrafficSimulator(engine)

    tp = 0
    fp = 0
    tn = 0
    fn = 0
    latencies_ms: list[float] = []
    scenario_results: list[dict[str, Any]] = []

    # 1. Normal baseline flows (expected: 0 alerts)
    normal_fp = 0
    t_norm_start = time.perf_counter()
    for i in range(normal_flows_count):
        flow = FlowEvent(
            src_ip="10.0.1.15",
            src_port=50000 + i,
            dst_ip="93.184.216.34",
            dst_port=443,
            protocol=Protocol.TCP,
            state="ESTABLISHED",
            bytes_sent=512,
            bytes_recv=2048,
            packet_count=4,
            process_name="chrome.exe",
            source_type=SourceType.SIMULATOR,
        )
        t0 = time.perf_counter()
        alerts = engine.process_flow(flow)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        if alerts:
            fp += 1
            normal_fp += 1
        else:
            tn += 1

    scenario_results.append(
        {
            "scenario": "normal_baseline",
            "expected": "no_alert",
            "flows_sent": normal_flows_count,
            "alerts_triggered": normal_fp,
            "detected": normal_fp == 0,
            "latency_ms": round((time.perf_counter() - t_norm_start) * 1000.0, 2),
        }
    )

    # 2. Labeled attack scenarios (expected: >= 1 alert per scenario)
    total_flows = normal_flows_count
    for scenario in SCENARIOS:
        t0 = time.perf_counter()
        res = sim.run_scenario(scenario)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        total_flows += res["flows_sent"]
        latencies_ms.append(elapsed_ms / max(res["flows_sent"], 1))

        detected = res["alerts_triggered"] > 0
        if detected:
            tp += 1
        else:
            fn += 1

        scenario_results.append(
            {
                "scenario": scenario,
                "expected": "alert",
                "flows_sent": res["flows_sent"],
                "alerts_triggered": res["alerts_triggered"],
                "detected": detected,
                "latency_ms": round(elapsed_ms, 2),
            }
        )

    storage.close()

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    avg_latency_ms = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0

    return {
        "total_flows": total_flows,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "avg_flow_latency_ms": round(avg_latency_ms, 3),
        "scenarios": scenario_results,
    }

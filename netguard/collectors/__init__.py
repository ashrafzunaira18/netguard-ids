"""Traffic collectors for NetGuard IDS."""

from netguard.collectors.os_monitor import OSConnectionMonitor
from netguard.collectors.simulator import TrafficSimulator

__all__ = ["OSConnectionMonitor", "TrafficSimulator"]

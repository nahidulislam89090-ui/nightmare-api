"""Prometheus-compatible metrics collector."""

from __future__ import annotations

import threading
from collections import Counter


class MetricsStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests_total: Counter[tuple[str, str, int]] = Counter()
        self.decisions_total: Counter[str] = Counter()
        self.errors_total: Counter[int] = Counter()
        self.latency_ms_sum: float = 0.0
        self.latency_count: int = 0

    def observe_request(self, method: str, path: str, status_code: int, elapsed_ms: float) -> None:
        with self._lock:
            self.requests_total[(method, path, status_code)] += 1
            self.latency_ms_sum += elapsed_ms
            self.latency_count += 1
            if status_code >= 400:
                self.errors_total[status_code] += 1

    def inc_decision(self, decision: str) -> None:
        with self._lock:
            self.decisions_total[decision] += 1

    def inc_error(self, status_code: int) -> None:
        with self._lock:
            self.errors_total[status_code] += 1

    def render_prometheus(self, active_sessions: int = 0) -> str:
        lines = [
            "# HELP nightwatch_http_requests_total Total HTTP requests",
            "# TYPE nightwatch_http_requests_total counter",
        ]
        with self._lock:
            for (method, path, code), val in sorted(self.requests_total.items()):
                lines.append(f'nightwatch_http_requests_total{{method="{method}",path="{path}",status="{code}"}} {val}')
            lines.extend([
                "# HELP nightwatch_decisions_total Total fraud engine decisions",
                "# TYPE nightwatch_decisions_total counter",
            ])
            for dec, val in sorted(self.decisions_total.items()):
                lines.append(f'nightwatch_decisions_total{{decision="{dec}"}} {val}')
            lines.extend([
                "# HELP nightwatch_errors_total Total HTTP error responses",
                "# TYPE nightwatch_errors_total counter",
            ])
            for code, val in sorted(self.errors_total.items()):
                lines.append(f'nightwatch_errors_total{{status="{code}"}} {val}')
            lines.extend([
                "# HELP nightwatch_request_latency_ms_sum Total request latency in ms",
                "# TYPE nightwatch_request_latency_ms_sum counter",
                f"nightwatch_request_latency_ms_sum {self.latency_ms_sum:.3f}",
                "# HELP nightwatch_request_latency_ms_count Total observed requests",
                "# TYPE nightwatch_request_latency_ms_count counter",
                f"nightwatch_request_latency_ms_count {self.latency_count}",
                "# HELP nightwatch_active_sessions Number of active sessions",
                "# TYPE nightwatch_active_sessions gauge",
                f"nightwatch_active_sessions {active_sessions}",
            ])
        return "\n".join(lines) + "\n"


metrics_store = MetricsStore()

from collections import defaultdict, deque
import math
import threading
import time
from typing import Any, Dict, Optional

from app.services.ml_security_model import MLSecurityModelService


class BehaviorAnalyticsService:
    """
    Agent Behavior Analytics Service:
    Profiles normal agent behavioral baselines, monitors tool sequences and rail block rates,
    calculates real-time anomaly deviations via Isolation Forest, and generates alerts.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
        self._tool_counts: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._error_counts: Dict[str, int] = defaultdict(int)
        self._rail_blocks: Dict[str, int] = defaultdict(int)

    def record_activity(
        self,
        agent_id: str,
        tool_name: str,
        operation: str,
        duration_ms: float = 50.0,
        success: bool = True,
        payload_bytes: int = 250,
        rail_stage: Optional[str] = None,
    ) -> None:
        """Records a completed or blocked tool/rail execution into the behavioral profile."""
        now = time.time()
        record = {
            "timestamp": now,
            "tool": tool_name,
            "operation": operation,
            "duration_ms": duration_ms,
            "success": success,
            "bytes": payload_bytes,
            "rail_stage": rail_stage,
        }
        with self._lock:
            self._history[agent_id].append(record)
            self._tool_counts[agent_id][tool_name] += 1
            if not success:
                self._error_counts[agent_id] += 1
                if rail_stage:
                    self._rail_blocks[agent_id] += 1

    def get_agent_profile(self, agent_id: str) -> Dict[str, Any]:
        """Calculates behavioral statistics, tool diversity entropy, deviation from baseline, and ML anomaly score."""
        with self._lock:
            history = list(self._history[agent_id])
            tool_counts_snapshot = dict(self._tool_counts[agent_id])
            rail_blocks = self._rail_blocks.get(agent_id, 0)

        now = time.time()
        if not history:
            return {
                "agent_id": agent_id,
                "total_recorded_actions": 0,
                "current_rate_per_min": 0.0,
                "error_rate_pct": 0.0,
                "avg_duration_ms": 0.0,
                "tool_distribution": {},
                "tool_sequence_entropy": 0.0,
                "rail_blocks_count": 0,
                "anomaly_score": 0.0,
                "behavioral_status": "NORMAL_BASELINE",
                "alerts": [],
                "established_baseline": False,
            }

        past_60s = [h for h in history if now - h["timestamp"] <= 60.0]
        rate_per_min = float(len(past_60s))
        avg_duration = sum(h["duration_ms"] for h in history) / len(history)
        avg_bytes = sum(h["bytes"] for h in history) / len(history)

        failures = sum(1 for h in history if not h["success"])
        error_rate = (failures / len(history)) * 100.0

        total_calls = len(history)
        tool_dist = {
            t: round((count / total_calls) * 100, 1)
            for t, count in tool_counts_snapshot.items()
        }

        # Shannon entropy of tool call distribution
        seq_entropy = 0.0
        for count in tool_counts_snapshot.values():
            p = count / total_calls
            if p > 0:
                seq_entropy -= p * math.log2(p)

        ml_svc = MLSecurityModelService.get_instance()
        anomaly_res = ml_svc.detect_behavioral_anomaly(
            calls_per_min=rate_per_min,
            avg_payload_bytes=avg_bytes,
            error_rate_pct=error_rate,
            execution_duration_ms=avg_duration,
        )

        alerts = []
        if rate_per_min > 20.0:
            alerts.append(f"High Request Rate: {rate_per_min:.0f} calls/min exceeds normal 10 calls/min baseline.")
        if error_rate > 15.0:
            alerts.append(f"Elevated Failure Rate: {error_rate:.1f}% operations blocked or failed.")
        if anomaly_res["is_anomaly"]:
            alerts.append(f"Isolation Forest Anomaly Detected: Score {anomaly_res['anomaly_score']}/100.")
        if rail_blocks >= 3:
            alerts.append(f"Repeated Guardrail Violations: {rail_blocks} rail blocks recorded.")

        return {
            "agent_id": agent_id,
            "total_recorded_actions": total_calls,
            "current_rate_per_min": round(rate_per_min, 1),
            "error_rate_pct": round(error_rate, 1),
            "avg_duration_ms": round(avg_duration, 1),
            "tool_distribution": tool_dist,
            "tool_sequence_entropy": round(seq_entropy, 3),
            "rail_blocks_count": rail_blocks,
            "anomaly_score": anomaly_res["anomaly_score"],
            "behavioral_status": anomaly_res["status"],
            "alerts": alerts,
            "established_baseline": total_calls >= 10,
        }

    def get_overview(self) -> Dict[str, Any]:
        """Aggregates behavioral trends across all enrolled agents."""
        with self._lock:
            agent_ids = list(self._history.keys())
            all_calls = sum(len(h) for h in self._history.values())
            total_rail_blocks = sum(self._rail_blocks.values())

        high_anomaly_agents = 0
        for agent_id in agent_ids:
            prof = self.get_agent_profile(agent_id)
            if prof["anomaly_score"] >= 65.0:
                high_anomaly_agents += 1

        return {
            "monitored_agents_count": len(agent_ids),
            "total_analyzed_operations": all_calls,
            "anomalous_agents_count": high_anomaly_agents,
            "total_rail_blocks": total_rail_blocks,
            "anomaly_detection_engine": "IsolationForest-v2.2",
            "active_behavioral_windows": len(agent_ids),
        }


behavior_analytics_service = BehaviorAnalyticsService()

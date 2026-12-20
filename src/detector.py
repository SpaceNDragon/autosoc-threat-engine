from collections import defaultdict, deque
from datetime import datetime, timezone
import re
import time
from typing import Any, Dict, List, Optional
import yaml

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

class DetectionEngine:
    def __init__(self, rules_path: str) -> None:
        self.rules = self._load_rules(rules_path)
        self._event_windows: Dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._cooldowns: Dict[tuple[str, str], float] = {}

    def _load_rules(self, rules_path: str) -> List[Dict[str, Any]]:
        with open(rules_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        compiled_rules = []
        for rule in data.get("rules", []):
            rule["compiled_pattern"] = re.compile(rule["pattern"], re.IGNORECASE)
            compiled_rules.append(rule)
        return compiled_rules

    def analyze_line(self, log_line: str) -> Optional[Dict[str, Any]]:
        ip_match = IP_REGEX.search(log_line)
        if not ip_match:
            return None
        source_ip = ip_match.group(0)
        now = time.time()

        for rule in self.rules:
            if not rule["compiled_pattern"].search(log_line):
                continue
            key = (rule["id"], source_ip)
            window = rule.get("window_seconds", 60)
            threshold = rule.get("threshold", 1)

            timestamps = self._event_windows[key]
            timestamps.append(now)
            while timestamps and (now - timestamps[0]) > window:
                timestamps.popleft()

            if len(timestamps) >= threshold:
                last_fired = self._cooldowns.get(key, 0)
                if now - last_fired < window:
                    return None
                self._cooldowns[key] = now
                timestamps.clear()
                return {
                    "alert_id": f"{rule['id']}-{int(now)}",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "rule_id": rule["id"],
                    "rule_name": rule["name"],
                    "severity": rule["severity"],
                    "mitre_tactic": rule["mitre_tactic"],
                    "mitre_technique": rule["mitre_technique"],
                    "source_ip": source_ip,
                    "action": rule["action"],
                    "raw_log": log_line.strip(),
                }
        return None

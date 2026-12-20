import ipaddress
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Dict, Set
import requests

class SOARResponder:
    def __init__(self, reports_dir: str) -> None:
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.blocklist_file = self.reports_dir / "blocklist.txt"
        self.webhook_url = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
        self.enable_iptables = os.getenv("ENABLE_IPTABLES_BLOCK", "false").lower() == "true"
        self._blocked_ips: Set[str] = self._load_blocklist()

    def _load_blocklist(self) -> Set[str]:
        if not self.blocklist_file.exists():
            return set()
        return {
            line.strip()
            for line in self.blocklist_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        }

    def execute_playbook(self, alert: Dict[str, Any], intel: Dict[str, Any]) -> Dict[str, Any]:
        actions_taken = []
        if alert["action"] == "block_and_alert":
            actions_taken.append(self._block_ip(alert["source_ip"]))
        incident_record = {
            "alert": alert,
            "threat_intel": intel,
            "soar_actions": actions_taken,
        }
        report_path = self._save_incident_report(incident_record)
        actions_taken.append(f"Incident report saved: {report_path.name}")
        if self.webhook_url:
            self._send_discord_alert(alert, intel, actions_taken)
            actions_taken.append("Discord SOC alert dispatched")
        return incident_record

    def _block_ip(self, ip_str: str) -> str:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback:
            return f"Skipped blocking private/loopback IP {ip_str}"
        if ip_str in self._blocked_ips:
            return f"IP {ip_str} already present in active blocklist"
        self._blocked_ips.add(ip_str)
        with open(self.blocklist_file, "a", encoding="utf-8") as f:
            f.write(f"{ip_str}\n")
        if self.enable_iptables:
            subprocess.run(["iptables", "-A", "INPUT", "-s", str(ip_obj), "-j", "DROP"], check=False)
            return f"Blocked {ip_str} via iptables and recorded in blocklist.txt"
        return f"Simulated firewall block: added {ip_str} to reports/blocklist.txt"

    def _save_incident_report(self, record: Dict[str, Any]) -> Path:
        filename = f"incident_{record['alert']['alert_id']}.json"
        path = self.reports_dir / filename
        path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        return path

    def _send_discord_alert(self, alert: Dict[str, Any], intel: Dict[str, Any], actions: list[str]) -> None:
        payload = {
            "embeds": [{
                "title": f"[{alert['severity']}] {alert['rule_name']}",
                "color": 15158332 if alert["severity"] == "CRITICAL" else 15105570,
                "fields": [
                    {"name": "Source IP", "value": alert["source_ip"], "inline": True},
                    {"name": "MITRE ATT&CK", "value": f"{alert['mitre_tactic']} ({alert['mitre_technique']})", "inline": True},
                    {"name": "Abuse Confidence", "value": f"{intel['abuse_confidence_score']}% ({intel['country_code']})", "inline": True},
                    {"name": "Automated Response", "value": "\n".join(actions), "inline": False},
                ],
            }]
        }
        try:
            requests.post(self.webhook_url, json=payload, timeout=5)
        except requests.RequestException:
            pass

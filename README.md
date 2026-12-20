# AutoSOC — Real-Time Threat Detection & SOAR Engine

A lightweight, containerised Security Operations Center (SOC) pipeline that ingests server logs in real time, detects intrusions via YAML detection rules mapped to **MITRE ATT&CK**, enriches attacker IPs using **AbuseIPDB**, and executes automated **SOAR** response playbooks.

## Architecture

```

## Detection Coverage (MITRE ATT&CK)

| Rule ID | Detection Name | MITRE Tactic | Technique ID | Severity | Automated Response |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SOC-001` | SSH Brute Force (5 fails / 60s) | Credential Access | `T1110.001` | HIGH | Block IP + Report + Alert |
| `SOC-002` | SQL Injection Probe | Initial Access | `T1190` | CRITICAL | Block IP + Report + Alert |
| `SOC-003` | Directory Traversal | Discovery | `T1083` | HIGH | Report + Alert |

## Quick Start
## Security & Engineering Decisions
- **Input Sanitisation:** Every IP address is validated with Python's `ipaddress` module before any firewall action to prevent command injection and accidental private-IP lockouts.
- **Least Privilege Container:** Runs as non-root (`socuser`) with `rules/` mounted read-only (`:ro`).
- **Alert Fatigue Prevention:** Sliding-window cooldowns suppress duplicate alerts for the same IP and rule inside the active time window.

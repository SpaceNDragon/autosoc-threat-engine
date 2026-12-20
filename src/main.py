import logging
import os
from pathlib import Path
import time
from dotenv import load_dotenv
from src.detector import DetectionEngine
from src.enricher import ThreatIntelEnricher
from src.responder import SOARResponder

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
logger = logging.getLogger("AutoSOC")

def tail_file(filepath: Path):
    filepath.parent.mkdir(parents=True, exist_ok=True)
    filepath.touch(exist_ok=True)
    with open(filepath, "r", encoding="utf-8") as file:
        file.seek(0, os.SEEK_END)
        while True:
            line = file.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line

def run() -> None:
    load_dotenv()
    log_path = Path(os.getenv("LOG_FILE_PATH", "logs/sample_security.log"))
    rules_path = Path(os.getenv("RULES_FILE_PATH", "rules/detection_rules.yaml"))
    reports_dir = os.getenv("REPORTS_DIR", "reports")

    detector = DetectionEngine(str(rules_path))
    enricher = ThreatIntelEnricher()
    responder = SOARResponder(reports_dir)

    logger.info("AutoSOC Engine started. Loaded %d rules.", len(detector.rules))
    logger.info("Monitoring log stream: %s", log_path)

    for line in tail_file(log_path):
        alert = detector.analyze_line(line)
        if not alert:
            continue
        logger.warning(
            "ALERT [%s] %s | IP=%s | MITRE=%s (%s)",
            alert["severity"], alert["rule_name"], alert["source_ip"],
            alert["mitre_technique"], alert["mitre_tactic"],
        )
        intel = enricher.enrich_ip(alert["source_ip"])
        logger.info(
            "ENRICHED IP=%s | Score=%s%% | ISP=%s | Country=%s",
            alert["source_ip"], intel["abuse_confidence_score"],
            intel["isp"], intel["country_code"],
        )
        record = responder.execute_playbook(alert, intel)
        for action in record["soar_actions"]:
            logger.info("SOAR ACTION: %s", action)

if __name__ == "__main__":
    run()

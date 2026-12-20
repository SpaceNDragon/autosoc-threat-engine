import os
from typing import Any, Dict
import requests

class ThreatIntelEnricher:
    ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self) -> None:
        self.api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self._cache: Dict[str, Dict[str, Any]] = {}

    def enrich_ip(self, ip_address: str) -> Dict[str, Any]:
        if ip_address in self._cache:
            return self._cache[ip_address]
        if not self.api_key:
            result = self._mock_enrichment(ip_address)
            self._cache[ip_address] = result
            return result
        try:
            response = requests.get(
                self.ABUSEIPDB_URL,
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": ip_address, "maxAgeInDays": 90},
                timeout=5,
            )
            response.raise_for_status()
            data = response.json().get("data", {})
            result = {
                "provider": "AbuseIPDB",
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "country_code": data.get("countryCode", "UNKNOWN"),
                "isp": data.get("isp", "Unknown ISP"),
                "total_reports": data.get("totalReports", 0),
            }
        except requests.RequestException as exc:
            result = {
                "provider": "AbuseIPDB (fallback)",
                "abuse_confidence_score": -1,
                "country_code": "N/A",
                "isp": "Lookup failed",
                "total_reports": 0,
                "error": str(exc),
            }
        self._cache[ip_address] = result
        return result

    @staticmethod
    def _mock_enrichment(ip_address: str) -> Dict[str, Any]:
        mock_db = {
            "185.220.101.42": {"score": 98, "country": "DE", "isp": "Tor Exit Node", "reports": 1420},
            "203.0.113.55": {"score": 85, "country": "NL", "isp": "Bulletproof Hosting Ltd", "reports": 312},
            "198.51.100.77": {"score": 64, "country": "US", "isp": "Cloud VPS Provider", "reports": 47},
        }
        entry = mock_db.get(
            ip_address,
            {"score": 25, "country": "UNKNOWN", "isp": "Unclassified Network", "reports": 2},
        )
        return {
            "provider": "MockThreatIntel (set ABUSEIPDB_API_KEY for live lookup)",
            "abuse_confidence_score": entry["score"],
            "country_code": entry["country"],
            "isp": entry["isp"],
            "total_reports": entry["reports"],
        }

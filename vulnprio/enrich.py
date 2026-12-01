"""Enrich CVEs with CVSS v3.x vectors (NVD API 2.0) and EPSS exploit probability (FIRST API).

A local JSON cache is used first so the tool works offline and doesn't hammer the APIs.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"


class Enricher:
    def __init__(self, cache_path: str | Path, online: bool = False, nvd_api_key: str | None = None):
        self.cache_path = Path(cache_path)
        self.online = online
        self.nvd_api_key = nvd_api_key
        self.cache: dict[str, dict] = {}
        if self.cache_path.exists():
            self.cache = json.loads(self.cache_path.read_text())

    def save(self) -> None:
        self.cache_path.write_text(json.dumps(self.cache, indent=2, sort_keys=True))

    def get(self, cve: str) -> dict:
        cve = cve.strip().upper()
        if cve in self.cache:
            return self.cache[cve]
        if not self.online:
            return {}
        record = {**self._fetch_nvd(cve), **self._fetch_epss(cve)}
        if record:
            self.cache[cve] = record
        return record

    def _fetch_nvd(self, cve: str) -> dict:
        import requests

        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
        resp = requests.get(NVD_URL, params={"cveId": cve}, headers=headers, timeout=30)
        resp.raise_for_status()
        time.sleep(0.7 if self.nvd_api_key else 6.5)  # respect NVD rate limits
        vulns = resp.json().get("vulnerabilities", [])
        if not vulns:
            return {}
        item = vulns[0]["cve"]
        metrics = item.get("metrics", {})
        vector = None
        for key in ("cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key) or []
            primary = [e for e in entries if e.get("type") == "Primary"] or entries
            if primary:
                vector = primary[0]["cvssData"]["vectorString"]
                break
        cwe = None
        for weakness in item.get("weaknesses", []):
            for desc in weakness.get("description", []):
                if desc.get("value", "").startswith("CWE-"):
                    cwe = desc["value"]
                    break
            if cwe:
                break
        return {"vector": vector, "cwe": cwe}

    def _fetch_epss(self, cve: str) -> dict:
        import requests

        resp = requests.get(EPSS_URL, params={"cve": cve}, timeout=30)
        resp.raise_for_status()
        data = resp.json().get("data", [])
        if not data:
            return {}
        return {"epss": float(data[0]["epss"]), "epss_percentile": float(data[0]["percentile"])}

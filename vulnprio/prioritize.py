"""Core prioritization logic: base CVSS -> environmental CVSS with asset context -> priority tier."""
from __future__ import annotations

import pandas as pd

from . import cvss31
from .attack_map import format_techniques
from .enrich import Enricher

CRITICALITY_TO_REQ = {"high": "H", "medium": "M", "low": "L"}

TIER_ORDER = {"P1 - Fix now": 1, "P2 - Fix this sprint": 2, "P3 - Scheduled": 3, "P4 - Monitor": 4}


def load_nessus(path: str) -> pd.DataFrame:
    """Load a Nessus CSV export and keep one row per (host, port, CVE)."""
    df = pd.read_csv(path, dtype=str).fillna("")
    df = df[df["CVE"].str.strip() != ""].copy()
    df["CVE"] = df["CVE"].str.split(",")
    df = df.explode("CVE")
    df["CVE"] = df["CVE"].str.strip().str.upper()
    return df.drop_duplicates(subset=["Host", "Port", "CVE"]).reset_index(drop=True)


def load_assets(path: str) -> pd.DataFrame:
    assets = pd.read_csv(path, dtype=str).fillna("")
    assets["criticality"] = assets["criticality"].str.lower().str.strip()
    assets["internet_exposed"] = assets["internet_exposed"].str.lower().isin(["yes", "true", "1", "y"])
    return assets.set_index("host")


def environmental_vector(base_vector: str, criticality: str, internet_exposed: bool) -> str:
    """Chain environmental metrics onto the base vector.

    - Security requirements (CR/IR/AR) come from business criticality of the asset.
    - Reachability: a network-vector flaw on a host that is NOT internet-exposed can only be reached
      from an adjacent/internal network, so Modified Attack Vector drops to Adjacent (MAV:A).
    """
    metrics = cvss31.parse_vector(base_vector)
    req = CRITICALITY_TO_REQ.get(criticality, "M")
    metrics.update({"CR": req, "IR": req, "AR": req})
    if metrics["AV"] == "N" and not internet_exposed:
        metrics["MAV"] = "A"
    return cvss31.build_vector(metrics)


def tier(env_score: float, epss: float | None, internet_exposed: bool) -> str:
    """Combine severity in context (environmental CVSS) with likelihood of exploitation (EPSS).

    CVSS measures how bad a flaw is; EPSS estimates how likely it is to be exploited in the next 30 days.
    A finding is only P1 when it is both severe in this environment AND likely to be exploited.
    If no EPSS data is available, fall back to severity alone so nothing critical is silently downgraded.
    """
    likely = True if epss is None else epss >= 0.10
    epss = epss or 0.0
    if (env_score >= 9.0 and likely) or (env_score >= 7.0 and likely and internet_exposed):
        return "P1 - Fix now"
    if env_score >= 7.0 or (env_score >= 4.0 and epss >= 0.10):
        return "P2 - Fix this sprint"
    if env_score >= 4.0:
        return "P3 - Scheduled"
    return "P4 - Monitor"


def prioritize(findings: pd.DataFrame, assets: pd.DataFrame, enricher: Enricher) -> pd.DataFrame:
    rows = []
    for _, f in findings.iterrows():
        info = enricher.get(f["CVE"])
        vector = info.get("vector")
        if not vector:
            continue
        host = f["Host"]
        asset = assets.loc[host] if host in assets.index else None
        criticality = asset["criticality"] if asset is not None else "medium"
        exposed = bool(asset["internet_exposed"]) if asset is not None else True
        env_vec = environmental_vector(vector, criticality, exposed)
        base = cvss31.score(vector)
        env = cvss31.score(env_vec)
        epss = info.get("epss")
        rows.append({
            "host": host,
            "hostname": asset["hostname"] if asset is not None and "hostname" in asset else "",
            "port": f.get("Port", ""),
            "cve": f["CVE"],
            "finding": f.get("Name", ""),
            "cwe": info.get("cwe", ""),
            "asset_criticality": criticality,
            "internet_exposed": exposed,
            "base_vector": vector,
            "base_score": base.base,
            "base_severity": base.base_severity,
            "environmental_vector": env_vec,
            "environmental_score": env.environmental,
            "environmental_severity": env.environmental_severity,
            "epss": epss,
            "priority": tier(env.environmental, epss, exposed),
            "attack_techniques": format_techniques(info.get("cwe")),
        })
    out = pd.DataFrame(rows)
    if out.empty:
        return out
    out["_tier"] = out["priority"].map(TIER_ORDER)
    out = out.sort_values(["_tier", "environmental_score", "epss"], ascending=[True, False, False])
    return out.drop(columns="_tier").reset_index(drop=True)


def summarize(results: pd.DataFrame) -> dict:
    base_crit_high = int(results["base_severity"].isin(["Critical", "High"]).sum())
    p1 = int((results["priority"] == "P1 - Fix now").sum())
    reduction = round(100 * (1 - p1 / base_crit_high), 1) if base_crit_high else 0.0
    return {
        "total_findings": len(results),
        "base_critical_or_high": base_crit_high,
        "p1_fix_now": p1,
        "urgent_list_reduction_pct": reduction,
        "by_priority": results["priority"].value_counts().sort_index().to_dict(),
    }

"""Command-line entry point: python -m vulnprio.cli --scan data/sample_nessus.csv --assets data/assets.csv"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .enrich import Enricher
from .prioritize import load_assets, load_nessus, prioritize, summarize


def write_markdown(results, summary, path: Path) -> None:
    lines = [
        "# Vulnerability Prioritization Report", "",
        f"- Findings analyzed: **{summary['total_findings']}**",
        f"- Critical/High by base CVSS alone: **{summary['base_critical_or_high']}**",
        f"- P1 (fix now) after environmental scoring: **{summary['p1_fix_now']}**",
        f"- Urgent list reduced by **{summary['urgent_list_reduction_pct']}%**", "",
        "## P1 - Fix now", "",
        "| Host | CVE | Base | Env | EPSS | Exposed | ATT&CK |",
        "|---|---|---|---|---|---|---|",
    ]
    for _, r in results[results["priority"] == "P1 - Fix now"].iterrows():
        epss = f"{r['epss']:.2f}" if r["epss"] == r["epss"] and r["epss"] is not None else "n/a"
        lines.append(f"| {r['host']} | {r['cve']} | {r['base_score']} | {r['environmental_score']} | {epss} | "
                     f"{'yes' if r['internet_exposed'] else 'no'} | {r['attack_techniques']} |")
    path.write_text("\n".join(lines) + "\n")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Context-aware vulnerability prioritization (CVSS v3.1 environmental + EPSS).")
    ap.add_argument("--scan", required=True, help="Nessus CSV export")
    ap.add_argument("--assets", required=True, help="Asset inventory CSV (host,hostname,criticality,internet_exposed)")
    ap.add_argument("--cache", default="data/cve_cache.json", help="CVE enrichment cache (JSON)")
    ap.add_argument("--online", action="store_true", help="Fetch missing CVEs from NVD and FIRST EPSS APIs")
    ap.add_argument("--out", default="output", help="Output directory")
    args = ap.parse_args(argv)

    enricher = Enricher(args.cache, online=args.online, nvd_api_key=os.getenv("NVD_API_KEY"))
    results = prioritize(load_nessus(args.scan), load_assets(args.assets), enricher)
    if args.online:
        enricher.save()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    results.to_csv(out / "prioritized_findings.csv", index=False)
    results.to_excel(out / "prioritized_findings.xlsx", index=False)
    summary = summarize(results)
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    write_markdown(results, summary, out / "report.md")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

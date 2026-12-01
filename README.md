# vuln-prioritizer

Context-aware vulnerability prioritization. Takes raw scanner output (Nessus CSV), enriches each CVE with its CVSS v3.x vector and EPSS exploit probability, then **re-scores every finding with CVSS v3.1 environmental metrics** based on the asset it was found on.

The problem: scanners rank by base CVSS, so a 9.8 on a low-value, internal-only test box looks just as urgent as a 9.8 on an internet-facing production server. This tool fixes that.

On the included sample scan, it cuts the "fix now" list from **19 Critical/High findings to 9** (a 52.6% reduction) without dropping anything that is both severe and likely to be exploited.

## How it works

1. **Parse** a Nessus CSV export (one row per host/port/CVE).
2. **Enrich** each CVE with its CVSS vector string and CWE from the [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities), and its exploit probability from the [FIRST EPSS API](https://www.first.org/epss/api). Results are cached locally.
3. **Chain environmental metrics** onto the base vector using the asset inventory:
   - **Security requirements (CR/IR/AR)** come from the asset's business criticality (high/medium/low).
   - **Reachability:** a network-vector flaw on a host that isn't internet-exposed can only be reached from an internal network, so Modified Attack Vector becomes Adjacent (`MAV:A`).

   Example: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → `.../CR:L/IR:L/AR:L/MAV:A`
4. **Score** with a from-scratch CVSS v3.1 calculator (base, temporal, environmental) that follows the [FIRST.org specification](https://www.first.org/cvss/v3.1/specification-document), including the Appendix A `Roundup` function.
5. **Tier** each finding by combining severity in context (environmental score) with likelihood (EPSS):

   | Tier | Rule |
   |---|---|
   | P1 – Fix now | Env ≥ 9.0 and likely exploited, or env ≥ 7.0, likely exploited, and internet-exposed |
   | P2 – Fix this sprint | Env ≥ 7.0, or env ≥ 4.0 with EPSS ≥ 10% |
   | P3 – Scheduled | Env ≥ 4.0 |
   | P4 – Monitor | Everything else |

   "Likely exploited" = EPSS ≥ 10%. If EPSS data is missing, the tool falls back to severity alone so nothing critical gets silently downgraded.
6. **Map** each weakness (CWE) to likely MITRE ATT&CK techniques for attack-path analysis.
7. **Report** to CSV, Excel, JSON summary, and a Markdown report.

## Example: same CVE, different priority

| Host | CVE | Base | Environmental | Why |
|---|---|---|---|---|
| web-prod-01 (high criticality, internet-facing) | CVE-2021-44228 (Log4Shell) | 10.0 | 10.0 | Reachable from the internet, critical asset → **P1** |
| test-app-01 (low criticality, internal) | CVE-2021-44228 (Log4Shell) | 10.0 | 8.0 | Internal only, low-value asset → **P2** |
| dc-01 (high criticality, internal) | CVE-2020-1472 (Zerologon) | 10.0 | 9.7 | Internal, but a domain controller with very high EPSS → still **P1** |

## Usage

```bash
pip install -r requirements.txt

# Offline, using the included cache
python -m vulnprio.cli --scan data/sample_nessus.csv --assets data/assets.csv

# Live enrichment from NVD + EPSS for CVEs not in the cache (optional NVD API key raises rate limits)
export NVD_API_KEY=your-key
python -m vulnprio.cli --scan your_scan.csv --assets your_assets.csv --online
```

Outputs go to `output/`: `prioritized_findings.csv`, `prioritized_findings.xlsx`, `summary.json`, `report.md`.

### Input formats

**Scan** (Nessus CSV export): needs `CVE`, `Host`, `Port`, `Name` columns.
**Assets** (`data/assets.csv`): `host, hostname, criticality (high|medium|low), internet_exposed (yes|no), owner`

## Tests

```bash
python -m pytest -q
```

The calculator is tested against NVD-published base scores for real CVEs (Log4Shell 10.0, BlueKeep 9.8, Apache Tika CVE-2018-1335 8.1, PrintNightmare 8.8, Heartbleed 7.5, Terrapin 5.9), plus temporal and environmental scoring, vector chaining, and invalid-vector handling.

## Notes

- The sample scan and asset inventory are synthetic lab data. CVE vectors match NVD; EPSS values in `data/cve_cache.json` are illustrative snapshots. Run with `--online` to pull live values.
- The CWE → ATT&CK mapping in `vulnprio/attack_map.py` is a curated starter set, not an exhaustive mapping.

## Project structure

```
vulnprio/
  cvss31.py       CVSS v3.1 calculator: parse, chain, and score vectors
  enrich.py       NVD + EPSS enrichment with local cache
  prioritize.py   environmental vector chaining, tiering, summary
  attack_map.py   CWE -> MITRE ATT&CK technique mapping
  cli.py          command-line interface and reports
data/             sample Nessus scan, asset inventory, CVE cache
tests/            pytest suite
```

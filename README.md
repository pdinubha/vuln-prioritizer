# vuln-prioritizer

Vulnerability scanners sort findings by base CVSS score, which ignores where the vulnerable system actually sits. A 9.8 on an internal test box and a 9.8 on an internet-facing production server end up next to each other in the report.

This tool takes a Nessus CSV export and an asset inventory, looks up each CVE's CVSS vector and EPSS score, and recalculates the CVSS v3.1 environmental score for each finding based on the asset it was found on. The result is a ranked list split into four priority tiers.

On the sample data, 19 findings are Critical or High by base score. After re-scoring, 9 of them end up in the top tier.

## Usage

```
pip install -r requirements.txt
python -m vulnprio.cli --scan data/sample_nessus.csv --assets data/assets.csv
```

Output goes to `output/`: a CSV, an Excel file, a JSON summary, and a short Markdown report.

To look up CVEs that aren't in the local cache, use `--online`. This calls the NVD API and the FIRST EPSS API. Set `NVD_API_KEY` if you have one, since the rate limit without a key is low.

## How the scoring works

The tool adds environmental metrics to each finding's base vector:

- `CR`/`IR`/`AR` (security requirements) are set from the asset's criticality in the inventory: high, medium, or low.
- If a finding has a network attack vector but the host isn't internet-facing, the modified attack vector is set to Adjacent (`MAV:A`).

For example:

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
-> CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L/MAV:A
```

The CVSS calculator in `vulnprio/cvss31.py` is written from the FIRST v3.1 spec, including the Roundup function from Appendix A. It's tested against NVD base scores for a handful of real CVEs (Log4Shell, BlueKeep, Heartbleed, PrintNightmare, CVE-2018-1335).

Priority tiers combine the environmental score with EPSS:

- **P1:** environmental score of 9.0 or higher and EPSS of at least 10%, or a score of 7.0 or higher, internet-facing, with EPSS of at least 10%
- **P2:** environmental score of 7.0 or higher, or 4.0 or higher with EPSS of at least 10%
- **P3:** environmental score of 4.0 or higher
- **P4:** everything else

If there's no EPSS data for a CVE, the tool goes by the score alone so nothing gets quietly downgraded.

Each finding's CWE is also mapped to a few likely ATT&CK techniques (`vulnprio/attack_map.py`). It's a small hand-written mapping and doesn't cover every CWE.

## Tests

```
python -m pytest -q
```

## Limitations

- The sample scan and inventory are made up. The CVE vectors come from NVD, but the EPSS values in the cache are rough snapshots, not live data.
- Reachability is a yes/no "internet-exposed" flag. A real version would use firewall rules or network segmentation data.
- The tier thresholds are my own choices, not a standard. They would need tuning per organization.

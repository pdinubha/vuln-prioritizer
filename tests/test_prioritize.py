from pathlib import Path

from vulnprio.enrich import Enricher
from vulnprio.prioritize import environmental_vector, load_assets, load_nessus, prioritize, summarize

DATA = Path(__file__).resolve().parent.parent / "data"


def test_internal_host_drops_to_adjacent():
    v = environmental_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "low", internet_exposed=False)
    assert "MAV:A" in v and "CR:L" in v


def test_exposed_critical_asset_keeps_network_vector():
    v = environmental_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "high", internet_exposed=True)
    assert "MAV" not in v and "CR:H" in v


def test_end_to_end_sample():
    results = prioritize(load_nessus(DATA / "sample_nessus.csv"), load_assets(DATA / "assets.csv"),
                         Enricher(DATA / "cve_cache.json"))
    assert len(results) == 21
    top = results.iloc[0]
    assert top["priority"] == "P1 - Fix now"
    # Log4Shell on an internet-facing, high-criticality web server must outrank the same CVE on a low-value internal test box
    log4j = results[results["cve"] == "CVE-2021-44228"].set_index("host")
    assert log4j.loc["10.0.1.10", "environmental_score"] > log4j.loc["10.0.4.41", "environmental_score"]
    s = summarize(results)
    assert s["p1_fix_now"] < s["base_critical_or_high"]


def test_low_epss_dos_is_not_p1_even_on_critical_asset():
    from vulnprio.prioritize import tier
    assert tier(9.3, 0.05, True) == "P2 - Fix this sprint"
    assert tier(9.3, None, True) == "P1 - Fix now"
    assert tier(9.7, 0.94, False) == "P1 - Fix now"

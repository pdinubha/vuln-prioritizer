import pytest

from vulnprio import cvss31

# Base scores published by NVD for well-known CVEs
@pytest.mark.parametrize("vector,expected", [
    ("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),   # CVE-2018-1335 Apache Tika
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),  # CVE-2021-44228 Log4Shell
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),   # CVE-2019-0708 BlueKeep
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),   # CVE-2014-0160 Heartbleed
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),   # CVE-2021-34527 PrintNightmare
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N", 5.9),   # CVE-2023-48795 Terrapin
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),   # typical local privilege escalation
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),   # typical reflected XSS
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_base_scores(vector, expected):
    assert cvss31.score(vector).base == expected


def test_roundup_spec_examples():
    assert cvss31.roundup(4.02) == 4.1
    assert cvss31.roundup(4.00) == 4.0
    assert cvss31.roundup(4.000001) == 4.0  # floating point artifact handled per Appendix A


def test_temporal_score():
    s = cvss31.score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C")
    assert s.temporal == 8.8


def test_environmental_without_modifiers_equals_temporal():
    v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    s = cvss31.score(v)
    assert s.environmental == s.base == 9.8


def test_environmental_reachability_and_requirements():
    v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L/MAV:A"
    s = cvss31.score(v)
    assert s.base == 9.8
    assert s.environmental < s.base


def test_vector_chaining_roundtrip():
    m = cvss31.parse_vector("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H")
    m.update({"CR": "H", "MAV": "A"})
    v = cvss31.build_vector(m)
    assert v == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H/MAV:A"
    assert cvss31.parse_vector(v)["MAV"] == "A"


@pytest.mark.parametrize("bad", ["CVSS:3.1/AV:N/AC:L", "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:2.0/AV:N"])
def test_invalid_vectors_rejected(bad):
    with pytest.raises(ValueError):
        cvss31.parse_vector(bad)

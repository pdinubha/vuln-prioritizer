"""CVSS v3.1 calculator (base, temporal, environmental) following the FIRST.org specification.

https://www.first.org/cvss/v3.1/specification-document
"""
from __future__ import annotations

import math
from dataclasses import dataclass

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
E = {"X": 1.0, "H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91}
RL = {"X": 1.0, "U": 1.0, "W": 0.97, "T": 0.96, "O": 0.95}
RC = {"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92}
REQ = {"X": 1.0, "H": 1.5, "M": 1.0, "L": 0.5}

BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
VALID = {
    "AV": set(AV), "AC": set(AC), "PR": set(PR_UNCHANGED), "UI": set(UI), "S": {"U", "C"},
    "C": set(CIA), "I": set(CIA), "A": set(CIA),
    "E": set(E), "RL": set(RL), "RC": set(RC),
    "CR": set(REQ), "IR": set(REQ), "AR": set(REQ),
    "MAV": set(AV) | {"X"}, "MAC": set(AC) | {"X"}, "MPR": set(PR_UNCHANGED) | {"X"},
    "MUI": set(UI) | {"X"}, "MS": {"U", "C", "X"},
    "MC": set(CIA) | {"X"}, "MI": set(CIA) | {"X"}, "MA": set(CIA) | {"X"},
}


def roundup(value: float) -> float:
    """Round up to one decimal place, as defined in CVSS v3.1 Appendix A."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    """Parse a CVSS v3.x vector string into a metric dict. Accepts with or without the CVSS:3.x prefix."""
    parts = vector.strip().split("/")
    if parts and parts[0].startswith("CVSS:"):
        if parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
            raise ValueError(f"Unsupported CVSS version: {parts[0]}")
        parts = parts[1:]
    metrics: dict[str, str] = {}
    for part in parts:
        if not part:
            continue
        key, _, val = part.partition(":")
        if key not in VALID or val not in VALID[key]:
            raise ValueError(f"Invalid metric '{part}' in vector '{vector}'")
        if key in metrics:
            raise ValueError(f"Duplicate metric '{key}' in vector '{vector}'")
        metrics[key] = val
    missing = [m for m in BASE_METRICS if m not in metrics]
    if missing:
        raise ValueError(f"Vector '{vector}' is missing base metrics: {', '.join(missing)}")
    return metrics


def build_vector(metrics: dict[str, str]) -> str:
    """Build a canonical CVSS:3.1 vector string, chaining any temporal/environmental metrics after the base."""
    order = list(BASE_METRICS) + ["E", "RL", "RC", "CR", "IR", "AR",
                                  "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"]
    body = "/".join(f"{k}:{metrics[k]}" for k in order if k in metrics and not (k not in BASE_METRICS and metrics[k] == "X"))
    return "CVSS:3.1/" + body


def severity(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


@dataclass
class CvssScores:
    base: float
    temporal: float
    environmental: float
    impact_subscore: float
    exploitability_subscore: float

    @property
    def base_severity(self) -> str:
        return severity(self.base)

    @property
    def environmental_severity(self) -> str:
        return severity(self.environmental)


def score(vector: str | dict[str, str]) -> CvssScores:
    m = parse_vector(vector) if isinstance(vector, str) else dict(vector)
    changed = m["S"] == "C"

    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    pr = (PR_CHANGED if changed else PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]

    if impact <= 0:
        base = 0.0
    elif changed:
        base = roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = roundup(min(impact + exploitability, 10))

    e, rl, rc = E[m.get("E", "X")], RL[m.get("RL", "X")], RC[m.get("RC", "X")]
    temporal = roundup(base * e * rl * rc)

    def mod(key: str) -> str:
        val = m.get("M" + key, "X")
        return m[key] if val == "X" else val

    m_changed = mod("S") == "C"
    cr, ir, ar = REQ[m.get("CR", "X")], REQ[m.get("IR", "X")], REQ[m.get("AR", "X")]
    miss = min(1 - (1 - cr * CIA[mod("C")]) * (1 - ir * CIA[mod("I")]) * (1 - ar * CIA[mod("A")]), 0.915)
    if m_changed:
        m_impact = 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13
    else:
        m_impact = 6.42 * miss
    m_pr = (PR_CHANGED if m_changed else PR_UNCHANGED)[mod("PR")]
    m_exploit = 8.22 * AV[mod("AV")] * AC[mod("AC")] * m_pr * UI[mod("UI")]

    if m_impact <= 0:
        environmental = 0.0
    elif m_changed:
        environmental = roundup(roundup(min(1.08 * (m_impact + m_exploit), 10)) * e * rl * rc)
    else:
        environmental = roundup(roundup(min(m_impact + m_exploit, 10)) * e * rl * rc)

    return CvssScores(base, temporal, environmental, round(impact, 1), round(exploitability, 1))

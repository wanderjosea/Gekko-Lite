"""CVSS v4.0 Base (CVSS-B) using FIRST's MacroVector interpolation.

Adapted from FIRSTdotorg/cvss-v4-calculator, c5b0d409ae9f57c44264c6ce5f27d89298e1d32a.
Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"""
from __future__ import annotations

import math

from findings_pkg.io_safe import Refusal

PREFIX = "CVSS:4.0/"
METRICS = {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
           "VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN"}

# FIRST's six-digit MacroVector keys. Base has no Safety (EQ4 != 0)
# and Threat defaults to Attacked (EQ5 = 0). Include the EQ3/EQ6 neighbours.
_LOOKUP = {
    "000100": 10.0, "000101": 9.6, "000200": 9.3, "000201": 9.0, "001100": 9.3,
    "001101": 9.2, "001200": 8.8, "001201": 8.0, "002101": 7.9, "002201": 6.9,
    "010100": 9.5, "010101": 9.1, "010200": 9.2, "010201": 8.1, "011100": 9.2,
    "011101": 8.2, "011200": 8.4, "011201": 7.0, "012101": 7.1, "012201": 6.3,
    "100100": 9.4, "100101": 8.9, "100200": 8.7, "100201": 7.5, "101100": 8.6,
    "101101": 7.6, "101200": 7.2, "101201": 5.7, "102101": 6.5, "102201": 5.3,
    "110100": 9.0, "110101": 7.7, "110200": 7.7, "110201": 6.6, "111100": 7.4,
    "111101": 5.9, "111200": 6.1, "111201": 5.2, "112101": 5.8, "112201": 2.3,
    "200100": 8.6, "200101": 7.4, "200200": 7.0, "200201": 5.4, "201100": 7.2,
    "201101": 5.7, "201200": 5.3, "201201": 3.6, "202101": 4.7, "202201": 2.4,
    "210100": 7.3, "210101": 5.5, "210200": 5.4, "210201": 4.3, "211100": 6.1,
    "211101": 5.1, "211200": 4.6, "211201": 1.8, "212101": 2.4, "212201": 1.0,
}


def base_score(vector: str) -> float:
    """Validate the fixed order of all eleven Base metrics and interpolate their score."""
    head, *parts = vector.split("/")
    if head + "/" != PREFIX or len(parts) != len(METRICS):
        raise Refusal("invalid", "valor inválido para `cvss_vector`: se requieren las once métricas base v4.0")
    values = {}
    for (key, options), part in zip(METRICS.items(), parts):
        name, _, value = part.partition(":")
        if name != key or len(value) != 1 or value not in options:
            raise Refusal("invalid", f"valor inválido para `cvss_vector`: se esperaba {key} en el orden de CVSS 4.0 base")
        values[key] = value
    av, ac, at, pr, ui, vc, vi, va, sc, si, sa = values.values()
    if vc == vi == va == sc == si == sa == "N":
        return 0.0

    eq1 = 0 if av == pr == ui == "N" else 2 if av == "P" or "N" not in (av, pr, ui) else 1
    eq2 = int((ac, at) != ("L", "N"))
    eq3 = 0 if vc == vi == "H" else 1 if "H" in (vc, vi, va) else 2
    eq4 = 1 if "H" in (sc, si, sa) else 2
    eq6 = int(eq3 == 2)  # CR, IR and AR default to High in CVSS-B.

    def lookup(one=eq1, two=eq2, three=eq3, four=eq4, six=eq6):
        return _LOOKUP[f"{one}{two}{three}{four}0{six}"]

    # Only groups with a lower neighbour enter the mean. EQ5 always has
    # one and contributes zero. Keep FIRST's scale and order of operations
    # for the interpolation, including halfway cases at the final decimal.
    score = lookup()
    distances = [0.0]
    if eq1 < 2:
        ranks = [METRICS[k].index(values[k]) / 10 for k in ("AV", "PR", "UI")]
        if eq1 == 1:
            # First compatible maximum in FIRST's order: ANN, NLN, NNP.
            first = next(i for i, rank in enumerate(ranks) if rank)
            ranks[first] -= 0.1
        distances.append((score - lookup(one=eq1 + 1)) * (sum(ranks) / (0.4 if eq1 else 0.1)))
    if eq2 == 0:
        distances.append(0.0)
    if eq3 < 2:
        ranks = ["HLN".index(v) / 10 for v in (vc, vi, va)]
        if eq3 == 0:
            lower = max(lookup(three=1), lookup(six=1))
        else:
            # With default requirements the first maximum is LHH or HLH.
            ranks[0 if vc != "H" else 1] -= 0.1
            lower = lookup(six=1)
        distances.append((score - lower) * (sum(ranks) / ((7 + eq3) * 0.1)))
    if eq4 == 1:
        distance = sum(("HLN".index(v) + 1) / 10 - 0.1 for v in (sc, si, sa))
        distances.append((score - lookup(four=2)) * (distance / 0.5))
    result = score - sum(distances) / len(distances)
    return math.floor(result * 10 + 0.5) / 10

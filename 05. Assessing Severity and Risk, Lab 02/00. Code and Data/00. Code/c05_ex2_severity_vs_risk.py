# =====================================================================================
# c05_ex2_severity_vs_risk.py  -  Example 2, Class 5 (Tue., Dec. 8, 2026)
# 420-D05-AB Vulnerability Management - Cyber.SoHo Educational Hub
#
# TASK
#   For each of the 16 confirmed findings of AmberLoon Outfitters Inc.:
#   (1) recompute the CVSS base score from its vector with the official formulas
#       (version 3.1, or version 2 for the two old Greenbone checks) and compare it with
#       the score in the report; (2) translate the score into a severity band;
#   (3) rate the risk for AmberLoon with the course rubric: likelihood (1-5) x impact
#       (1-5); (4) list the findings whose risk band differs from their severity band;
#   (5) save everything as out/c05_risk_v1.csv.
#
# HOW IT IS RELATED TO THE LECTURE
#   Lesson 2: severity describes the vulnerability everywhere; risk describes it in one
#   organization. The rubric uses exposure, exploitation evidence, ease of attack,
#   support status and asset criticality. Lesson 3 then corrects the exposure with the
#   firewall rules (Example 3).
#
# WHERE IT IS USED LATER
#   Lab 2 Part 01 (columns "CVSS", "severity", "likelihood", "impact", "risk");
#   Lab 3, Day 13 (residual risk after the fixes); report, Day 10 (risk section).
#
# LEGAL NOTICE
#   Educational material - Cyber.SoHo / Asen Grozdanov. (c) 2026 Cyber.SoHo. All rights
#   reserved. This script reads one local file and contacts no system. Full terms:
#   https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# The csv module reads and writes the register correctly.
import csv
# The math module gives floor(), needed by the official rounding function of CVSS 3.1.
import math
# The os module creates the output folder.
import os

# The input register and the output file.
REGISTER, OUTPUT = "data/c05_register.csv", "out/c05_risk_v1.csv"

# CVSS 3.1 weights published by FIRST: attack vector, attack complexity, user interaction, impact levels.
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
# Attack complexity: Low or High.
AC = {"L": 0.77, "H": 0.44}
# User interaction: None or Required.
UI = {"N": 0.85, "R": 0.62}
# Confidentiality, integrity, availability: High, Low or None.
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

# The "Roundup" function of the CVSS 3.1 specification: round up to one decimal without floating-point errors.
def roundup(x):
    # Work with an integer: x multiplied by 100 000 and rounded.
    i = int(round(x * 100000))
    # If the value is already a multiple of 0.1, keep it.
    if i % 10000 == 0:
        # Return the value unchanged.
        return i / 100000.0
    # Otherwise go up to the next tenth.
    return (math.floor(i / 10000) + 1) / 10.0

# Compute a CVSS 3.1 base score from a vector such as "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".
def cvss31(vector):
    # Build a dictionary metric -> value, skipping the "CVSS:3.1" prefix.
    m = dict(p.split(":") for p in vector.split("/")[1:])
    # Scope Changed means the exploit can affect resources beyond the vulnerable component.
    changed = m["S"] == "C"
    # Privileges required: the weight depends on the scope.
    pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
    # Impact sub-score base (ISS) from confidentiality, integrity and availability.
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    # Impact: one formula when the scope is unchanged, another when it is changed.
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    # Exploitability: how easy it is to reach and trigger the flaw.
    exploitability = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    # No impact means a score of 0.
    if impact <= 0:
        # Return zero.
        return 0.0
    # Scope changed: multiply by 1.08, cap at 10, then round up.
    if changed:
        # Return the rounded score.
        return roundup(min(1.08 * (impact + exploitability), 10))
    # Scope unchanged: cap at 10, then round up.
    return roundup(min(impact + exploitability, 10))

# Compute a CVSS version 2 base score (still shown by some old scanner checks).
def cvss2(vector):
    # Build the dictionary metric -> value, for example {"AV": "N", "AC": "M", "Au": "N", ...}.
    m = dict(p.split(":") for p in vector.split("/"))
    # CVSS 2 weights for confidentiality, integrity and availability: None, Partial, Complete.
    w = {"N": 0.0, "P": 0.275, "C": 0.660}
    # Impact of version 2.
    impact = 10.41 * (1 - (1 - w[m["C"]]) * (1 - w[m["I"]]) * (1 - w[m["A"]]))
    # Exploitability of version 2: access vector x access complexity x authentication.
    expl = 20 * {"L": 0.395, "A": 0.646, "N": 1.0}[m["AV"]] * {"H": 0.35, "M": 0.61, "L": 0.71}[m["AC"]] * {"M": 0.45, "S": 0.56, "N": 0.704}[m["Au"]]
    # f(impact) is 0 when there is no impact, 1.176 otherwise.
    f = 0 if impact == 0 else 1.176
    # Version 2 rounds to the nearest tenth.
    return round(((0.6 * impact) + (0.4 * expl) - 1.5) * f, 1)

# Translate a score into the qualitative band of its CVSS version.
def severity(score, version):
    # Version 2 has three bands only: Low, Medium, High.
    if version == "2.0":
        # Return the version 2 band.
        return "Low" if score < 4 else "Medium" if score < 7 else "High"
    # Version 3.1 bands: None 0, Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0.
    return "None" if score == 0 else "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical"

# The course rubric gives points for the exposure of the vulnerable service.
EXPOSURE_POINTS = {"internet": 3, "internal": 1, "local": 0, "isolated": 0}
# Points for the exploitation evidence (the SSVC "Exploitation" decision point).
EXPLOITATION_POINTS = {"active": 2, "public poc": 1, "none": 0}

# The risk band from the risk score (scale of Class 1): 15-25 Critical, 10-14 High, 5-9 Medium, 1-4 Low.
def risk_band(r):
    # Return the band of the risk score.
    return "Critical" if r >= 15 else "High" if r >= 10 else "Medium" if r >= 5 else "Low"

# Read the register into a list of dictionaries.
with open(REGISTER, encoding="utf-8") as fh:
    # One dictionary per finding.
    rows = list(csv.DictReader(fh))
# Print the input line.
print(f"INPUT | {len(rows)} findings | rubric: L = exposure + exploitation + ease + support (1-5), I = criticality adjusted (1-5)")

# The list of results.
out = []
# Study each finding.
for r in rows:
    # The score written in the report (as text in the file, converted to a number).
    reported = float(r["score"])
    # The CVSS version of the finding: "3.1", "2.0" or "analyst".
    ver, vec = r["cvss_version"], r["vector"]
    # Recompute the score from the vector when a vector exists.
    computed = cvss31(vec) if ver == "3.1" else cvss2(vec) if ver == "2.0" else None
    # Ease point: 1 when the vector says network, low complexity, no privileges, no user action.
    ease = 1 if vec.startswith("CVSS:3.1") and all(x in vec for x in ("AV:N", "AC:L", "PR:N", "UI:N")) else 0
    # Likelihood = exposure + exploitation + ease + support, kept between 1 and 5.
    L = max(1, min(5, EXPOSURE_POINTS[r["exposure"]] + EXPLOITATION_POINTS[r["exploitation"]] + ease + (1 if r["end_of_support"] == "yes" else 0)))
    # The criticality of the asset (1-5) from the inventory of Class 1.
    crit = int(r["criticality"])
    # Impact: information only = 1; total technical impact = criticality; partial = criticality - 1 (at least 1).
    I = 1 if r["info_only"] == "yes" else crit if r["technical_impact"] == "total" else max(1, crit - 1)
    # Risk score and risk band.
    R = L * I
    # The severity band of the reported score (analyst scores are treated with the 3.1 bands).
    sev = severity(reported, "2.0" if ver == "2.0" else "3.1")
    # Keep everything for the output file.
    out.append(dict(id=r["id"], asset=r["asset"], cvss_version=ver, reported=reported, computed="" if computed is None else computed,
                    severity=sev, likelihood=L, impact=I, risk=R, risk_band=risk_band(R)))
    # Explain a difference between the reported score and the recomputed one.
    check = "no vector (analyst score)" if computed is None else "matches" if computed == reported else f"computed {computed}: see the note"
    # Print the ROW line used by the visualization.
    print(f"ROW | {r['id']} | {r['asset']} | CVSS {ver} {reported} ({check}) {sev} | L={L} I={I} | R={R} {risk_band(R)}")
    # When the register explains a difference, print it on a NOTE line.
    if r["note"]:
        # The note is written by the analyst in the register.
        print(f"NOTE | {r['id']} | {r['note']}")

# Print one SHIFT line for each finding whose risk band is not its severity band.
for o in out:
    # Compare the two bands.
    if o["severity"] != o["risk_band"]:
        # Show the direction of the change.
        print(f"SHIFT | {o['id']} | severity {o['severity']} -> risk {o['risk_band']} (R={o['risk']})")

# Sort by reported score (severity order) and by risk score (risk order), highest first.
by_sev = sorted(out, key=lambda o: -o["reported"])
# For the risk order, a higher score first; equal scores keep the register order.
by_risk = sorted(out, key=lambda o: -o["risk"])
# Print the first five of each order side by side.
print("RANK | by severity: " + " ".join(o["id"] for o in by_sev[:5]) + " | by risk: " + " ".join(o["id"] for o in by_risk[:5]))

# Create the output folder.
os.makedirs("out", exist_ok=True)
# Write the results.
with open(OUTPUT, "w", newline="", encoding="utf-8") as fh:
    # The columns of the risk file.
    w = csv.DictWriter(fh, fieldnames=list(out[0].keys()))
    # Header line.
    w.writeheader()
    # One line per finding.
    w.writerows(out)
# Final line with the count of band changes.
print(f"SAVED | {OUTPUT} | {len(out)} rows | {sum(o['severity'] != o['risk_band'] for o in out)} findings change band")

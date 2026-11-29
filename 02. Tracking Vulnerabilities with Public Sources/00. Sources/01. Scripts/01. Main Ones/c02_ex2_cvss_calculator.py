# =====================================================================================
# Cyber.SoHo Educational Hub - 420-D05-AB Vulnerability Management - Class 2 - Example 2
# File: c02_ex2_cvss_calculator.py      Language: Python 3 (Windows, Linux or macOS)
#
# TASK
#   Decode four real CVSS (Common Vulnerability Scoring System) version 3.1 vector
#   strings, look up the weight of each base metric, apply the formulas published by
#   FIRST (Forum of Incident Response and Security Teams) and check that the result is
#   the score published in the CVE (Common Vulnerabilities and Exposures) record.
#
# HOW IT RELATES TO THE LECTURE
#   Lesson 2 - "What the NVD (National Vulnerability Database) adds: CVSS, CWE, CPE".
#   A score is not magic: eight answers about the vulnerability (the vector) always
#   give the same number. Reading the vector tells you WHY a flaw is 10.0 or 6.5.
#
# WHERE THE RESULT IS USED LATER
#   Lab 1 Part 01: record the score AND the vector of each CVE in the watch list.
#   Lab 2 (Day 5): the base score is the starting point of the risk analysis, which
#   then adds AmberLoon's context (exposure, criticality, exploitation).
#
# DATA
#   data/c02_vectors.csv: four vectors copied from the official records of
#   CVE-2021-44228 (CISA ADP), CVE-2024-6387 (Red Hat), CVE-2026-96951 and
#   CVE-2026-124194 (Microsoft), read on November 29, 2026.
#
# LEGAL NOTICE
#   Educational material - Cyber.SoHo / Asen Grozdanov. (c) 2026 Cyber.SoHo. All rights
#   reserved. For use in an isolated, authorized lab environment only, against the
#   targets this exercise designates. This script only calculates; it contacts no
#   system. Full terms:
#   https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# Import csv: it reads the semicolon-separated list of vectors and writes the results.
import csv
# Import math: we need floor() for the official rounding rule.
import math

# Weights of AV (Attack Vector): Network, Adjacent, Local, Physical - the farther the attacker can be, the higher.
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
# Weights of AC (Attack Complexity): Low is easier for the attacker than High.
AC = {"L": 0.77, "H": 0.44}
# Weights of PR (Privileges Required) when the Scope is Unchanged: None, Low, High.
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
# Weights of PR when the Scope is Changed (the attack reaches beyond the vulnerable component).
PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
# Weights of UI (User Interaction): None needed, or Required (a person must click or open something).
UI = {"N": 0.85, "R": 0.62}
# Weights of the three impacts C, I, A (Confidentiality, Integrity, Availability): High, Low, None.
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


# The official "round up" of CVSS 3.1: always go UP to the next tenth (8.0943 becomes 8.1).
def roundup(x):
    # Work with a whole number of hundred-thousandths to avoid tiny floating-point errors.
    n = round(x * 100000)
    # If the value is already an exact tenth, keep it as it is.
    if n % 10000 == 0:
        # Return the unchanged value (for example 8.0 stays 8.0).
        return n / 100000.0
    # Otherwise move up to the next tenth.
    return (math.floor(n / 10000) + 1) / 10.0


# Translate a score into the qualitative rating of the specification.
def rating(score):
    # 0.0 is "None".
    if score == 0:
        # Return the rating for a score of zero.
        return "NONE"
    # 0.1 to 3.9 is "Low".
    if score < 4.0:
        # Return the rating for a low score.
        return "LOW"
    # 4.0 to 6.9 is "Medium".
    if score < 7.0:
        # Return the rating for a medium score.
        return "MEDIUM"
    # 7.0 to 8.9 is "High"; 9.0 to 10.0 is "Critical".
    return "HIGH" if score < 9.0 else "CRITICAL"


# Read the file: one dictionary per line, the first line gives the column names.
rows = list(csv.DictReader(open("data/c02_vectors.csv", encoding="utf-8"), delimiter=";"))
# The list that will receive one result per vector.
results = []
# Decode the vectors one by one.
for row in rows:
    # Announce the vector, the CVE and the organization that published the score.
    print(f"VECTOR | {row['id']} | {row['cve']} | {row['vector']} | by {row['source']}")
    # Split on "/" and drop the first piece ("CVSS:3.1"), which is only the version label.
    parts = row["vector"].split("/")[1:]
    # Turn every piece "AV:N" into an entry m["AV"] = "N" (temporal pieces such as E:F are ignored below).
    m = dict(p.split(":") for p in parts)
    # The Scope decides which Privileges Required table and which impact formula apply.
    changed = m["S"] == "C"
    # Look up the weight of the seven weighted metrics.
    w = {"AV": AV[m["AV"]], "AC": AC[m["AC"]], "PR": (PR_C if changed else PR_U)[m["PR"]], "UI": UI[m["UI"]], "C": CIA[m["C"]], "I": CIA[m["I"]], "A": CIA[m["A"]]}
    # Print each metric with its letter and its weight (the visualization draws these as bars).
    for key in ["AV", "AC", "PR", "UI", "C", "I", "A"]:
        # One line per metric, for example "METRIC | F-01 | AV | N | 0.85".
        print(f"METRIC | {row['id']} | {key} | {m[key]} | {w[key]}")
    # The Scope is a switch (changed or unchanged), not a weight; print it separately.
    print(f"METRIC | {row['id']} | S | {m['S']} | {'changed' if changed else 'unchanged'}")
    # ISS (Impact Sub-Score): the share of confidentiality, integrity and availability that can be lost.
    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    # Impact: one formula when the Scope changes, another when it does not.
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    # Exploitability: how easy the attack is (path, complexity, privileges, user action).
    exploit = 8.22 * w["AV"] * w["AC"] * w["PR"] * w["UI"]
    # Print the three intermediate values, rounded to four decimals for reading.
    print(f"PARTS | {row['id']} | ISS {iss:.4f} | impact {impact:.4f} | exploitability {exploit:.4f}")
    # No impact gives 0; otherwise add the two parts (x 1.08 if Scope changed), cap at 10 and round up.
    base = 0.0 if impact <= 0 else roundup(min(1.08 * (impact + exploit) if changed else impact + exploit, 10))
    # Compare our result with the score published in the record.
    check = "MATCH" if f"{base:.1f}" == row["published"] else "DIFFERENT"
    # Print the final line for this vector.
    print(f"BASE | {row['id']} | {base:.1f} | {rating(base)} | published {row['published']} | {check}")
    # Keep the result for the CSV file.
    results.append({"id": row["id"], "cve": row["cve"], "vector": row["vector"], "score": f"{base:.1f}", "rating": rating(base), "published": row["published"], "check": check})

# Write the results to a CSV file that Lab 1 Part 01 reuses.
with open("out/c02_ex2_cvss_results.csv", "w", newline="", encoding="utf-8") as f:
    # The keys of the first result become the header row.
    writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
    # Write the header row.
    writer.writeheader()
    # Write one row per vector.
    writer.writerows(results)
# Final line: how many published scores we reproduced exactly.
print(f"DONE | {sum(r['check'] == 'MATCH' for r in results)} of {len(results)} published scores reproduced | saved out/c02_ex2_cvss_results.csv")

# =====================================================================================
# Cyber.SoHo Educational Hub - 420-D05-AB Vulnerability Management - Class 2 - Example 1
# File: c02_ex1_cve_fact_card.py      Language: Python 3 (Windows, Linux or macOS)
#
# TASK
#   Read two official CVE (Common Vulnerabilities and Exposures) records saved in
#   JSON (JavaScript Object Notation) format, check that each identifier follows the
#   official syntax, pull out the eleven facts an analyst needs, print one "fact card"
#   per vulnerability and save the cards in a CSV (comma-separated values) file.
#
# HOW IT RELATES TO THE LECTURE
#   Lesson 1 - "The CVE identifier and the CVE record". A CVE ID names ONE vulnerability.
#   The record is written by a CNA (CVE Numbering Authority) and completed by an ADP
#   (Authorized Data Publisher) such as CISA (Cybersecurity and Infrastructure Security
#   Agency). The script shows where each fact sits in the record and who wrote it.
#
# WHERE THE RESULT IS USED LATER
#   Lab 1 Part 01 (tonight): one fact card per CVE that touches AmberLoon's software.
#   Example 5 and Lab 2: the cards are the first columns of the vulnerability watch list.
#   Days 10 and 14: the cards form the appendix of the Vulnerability Management Report.
#
# DATA
#   data/CVE-2021-44228.json and data/CVE-2024-6387.json are shortened copies of the
#   official records of the CVE List (github.com/CVEProject/cvelistV5), read on
#   November 29, 2026. Only fields the lecture uses were kept; nothing was changed.
#
# LEGAL NOTICE
#   Educational material - Cyber.SoHo / Asen Grozdanov. (c) 2026 Cyber.SoHo. All rights
#   reserved. For use in an isolated, authorized lab environment only, against the
#   targets this exercise designates. This script reads two local files and contacts
#   no system. Full terms:
#   https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# Import the json module: it turns the text of a .json file into Python dictionaries and lists.
import json
# Import the re module (regular expressions): it tests whether a text follows a pattern.
import re
# Import the csv module: it writes the fact cards in a format that any spreadsheet opens.
import csv
# Import Path: it builds file paths that work the same way on Windows, macOS and Linux.
from pathlib import Path

# The official syntax of an ID (identifier): "CVE", a dash, a 4-digit year, a dash, then 4 OR MORE digits.
CVE_PATTERN = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
# Five texts to test: the first two follow the syntax; each of the last three breaks one rule.
SAMPLES = ["CVE-2021-44228", "CVE-2026-136716", "CVE-21-44228", "cve-2024-6387", "CVE-2024-638"]
# The two records of tonight's lesson; both concern software on AmberLoon's web server WEB-01.
RECORDS = ["CVE-2021-44228", "CVE-2024-6387"]
# The folder that holds the saved records (data) and the folder that receives the results (out).
DATA, OUT = Path("data"), Path("out")


# A small function that explains WHY a text is not a valid CVE ID; it checks the three rules in order.
def reason(text):
    # Rule 1: the prefix is exactly "CVE-" written in capital letters.
    if not text.startswith("CVE-"):
        # Return the explanation of rule 1 to the caller.
        return "the prefix must be CVE- in capital letters"
    # Rule 2: the year has exactly four digits, followed by a dash.
    if not re.match(r"^CVE-\d{4}-", text):
        # Return the explanation of rule 2.
        return "the year must have 4 digits"
    # Otherwise rule 3 failed: the sequence number has fewer than 4 digits.
    return "the sequence number needs 4 or more digits"


# STEP 1 - test the five texts against the official syntax, one at a time.
for text in SAMPLES:
    # match() gives a "match object" when the whole text fits the pattern, and None when it does not.
    m = CVE_PATTERN.match(text)
    # Print VALID with the year and the sequence number, or INVALID with the rule that failed.
    print(f"ID | {text} | VALID: year {m.group(1)}, sequence {m.group(2)}" if m else f"ID | {text} | INVALID: {reason(text)}")

# The list that will collect one fact card (one dictionary) per CVE.
cards = []
# STEP 2 - read each record and pull out the facts of the card.
for cve in RECORDS:
    # Open the JSON file and convert its text into a Python dictionary named rec.
    rec = json.loads((DATA / f"{cve}.json").read_text(encoding="utf-8"))
    # The cveMetadata block holds the ID, the state, the CNA and the dates.
    meta = rec["cveMetadata"]
    # The CNA container holds the description written by the CVE Numbering Authority.
    cna = rec["containers"]["cna"]
    # The ADP containers hold facts added later by Authorized Data Publishers (here: CISA).
    adp = rec["containers"].get("adp", [])
    # Announce the record: its state and the short name of the CNA that published it.
    print(f"RECORD | {meta['cveId']} | state {meta['state']} | CNA {meta['assignerShortName']}")
    # Keep only the date part (YYYY-MM-DD, the first 10 characters) of the two timestamps.
    reserved, published = meta["dateReserved"][:10], meta["datePublished"][:10]
    # Print both dates; between them, the vendor prepares a fix before the public learns of the flaw.
    print(f"DATES | {cve} | reserved {reserved} | published {published}")
    # The first "affected" entry names the vendor (or the package) and the product.
    aff = cna["affected"][0]
    # Build "vendor product" when a vendor is given, otherwise use the package name alone.
    product = f"{aff.get('vendor', '')} {aff.get('product', aff.get('packageName', ''))}".strip()
    # Collect every CWE (Common Weakness Enumeration) ID listed in the problem types.
    cwes = [d.get("cweId", "") for p in cna.get("problemTypes", []) for d in p["descriptions"]]
    # Print the product and the weakness categories (the KIND of mistake).
    print(f"WHAT | {cve} | {product} | {' '.join(cwes)}")
    # Start with "no score found yet": no score, no vector string, no source.
    score, vector, source = None, "", ""
    # Look in the CNA container first, then in each ADP container.
    for box in [cna] + adp:
        # A container may list several metrics; we look for the CVSS (Common Vulnerability Scoring System) 3.1 one.
        for metric in box.get("metrics", []):
            # Keep the FIRST CVSS 3.1 score met, together with the vector and the short name of its author.
            if "cvssV3_1" in metric and score is None:
                # Read the base score (as a decimal number), the vector string and the provider in one assignment.
                score, vector, source = float(metric["cvssV3_1"]["baseScore"]), metric["cvssV3_1"]["vectorString"], box["providerMetadata"]["shortName"]
    # Print the score WITH its author: a score without a source cannot be checked.
    print(f"SCORE | {cve} | {score} | {vector} | by {source}")
    # Assume "not listed" until a KEV (Known Exploited Vulnerabilities) entry is found.
    kev = "not listed"
    # Go through every metric of every ADP container.
    for box in adp:
        # KEV entries are metrics of type "other" whose content type is "kev".
        for metric in box.get("metrics", []):
            # When a KEV entry exists, read the date on which CISA added the CVE to its catalog.
            if metric.get("other", {}).get("type") == "kev":
                # Store that date; a date means "exploited in real attacks" according to CISA.
                kev = metric["other"]["content"]["dateAdded"]
    # Print the KEV status of the CVE.
    print(f"KEV | {cve} | {kev}")
    # Assemble the card: one key per column of the CSV file (eleven facts plus the title).
    card = {"cve": cve, "state": meta["state"], "cna": meta["assignerShortName"], "reserved": reserved, "published": published, "product": product, "cwe": " ".join(cwes), "cvss": score, "vector": vector, "score_by": source, "kev_added": kev, "title": cna["title"][:90]}
    # Add the card to the list.
    cards.append(card)
    # Print the card on one line, ready to paste into the lab report.
    print(f"CARD | {cve} | {product} | CVSS {score} by {source} | KEV {kev} | published {published}")

# STEP 3 - create the output folder if it does not exist yet (exist_ok avoids an error if it does).
OUT.mkdir(exist_ok=True)
# Open the CSV file for writing; newline="" prevents blank lines between rows on Windows.
with open(OUT / "c02_ex1_fact_cards.csv", "w", newline="", encoding="utf-8") as f:
    # DictWriter writes dictionaries; the keys of the first card become the header row.
    writer = csv.DictWriter(f, fieldnames=list(cards[0].keys()))
    # Write the header row.
    writer.writeheader()
    # Write one row per fact card.
    writer.writerows(cards)
# Confirm the name of the file and the number of cards it holds.
print(f"SAVED | out/c02_ex1_fact_cards.csv | {len(cards)} cards")

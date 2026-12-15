# kev_watch.py - daily KEV watch for AmberLoon (420-D05-AB, Lab 3 Part 02). Python 3.10 or later, standard library only.
# Run it on your own computer (not inside the isolated lab network), after downloading the catalog from cisa.gov:
#   https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
# Usage: python3 kev_watch.py register.csv known_exploited_vulnerabilities.json [days]
# Import the CSV and JSON readers, the command-line arguments and the date tools.
import csv, json, sys, datetime as dt
# Map every CVE identifier of the register to the finding IDs that use it (one CVE can appear in several findings).
reg = {}
# Read the register exported from Lab 3 (the same columns as c10_register_dec18.csv).
for row in csv.DictReader(open(sys.argv[1], encoding="utf-8")):
    # Keep only the entries identified by a CVE (CWE-only findings cannot appear in the KEV catalog).
    if row["identifier"].startswith("CVE-"):
        # Add the finding ID to the list of this CVE.
        reg.setdefault(row["identifier"], []).append(row["id"])
# Load the catalog: a JSON object with catalogVersion, count and the list "vulnerabilities".
kev = json.load(open(sys.argv[2], encoding="utf-8"))
# Look-back window for new entries: 1 day by default (the script runs every morning), or the number given.
days = int(sys.argv[3]) if len(sys.argv) > 3 else 1
# First day of the window.
since = dt.date.today() - dt.timedelta(days=days)
# Words that name the products of AmberLoon's assets (inventory of Lab 1) - adapt them to your own lab.
WATCH = ("windows", "acrobat", "log4j", "linux kernel", "openssh", "network attached storage", "printer")
# Header line: which catalog, how many entries, when it was checked.
print(f"KEV catalog {kev['catalogVersion']} - {kev['count']} entries - checked {dt.date.today()} - window {days} day(s)")
# Go through every entry of the catalog.
for v in kev["vulnerabilities"]:
    # Text used for the product match: vendor and product in lower case.
    names = (v["vendorProject"] + " " + v["product"]).lower()
    # Case 1: a CVE of the register is in the catalog - its finding must follow the 7-day KEV due date.
    if v["cveID"] in reg:
        # Print the finding IDs, the CVE, the date it was added and the product.
        print(f"IN REGISTER  {','.join(reg[v['cveID']]):11} {v['cveID']:16} added {v['dateAdded']}  {v['vendorProject']} {v['product']}")
    # Case 2: a new entry names a product AmberLoon uses - check the asset and open a finding if it applies.
    elif dt.date.fromisoformat(v["dateAdded"]) >= since and any(w in names for w in WATCH):
        # Print it with its name so that the owner knows what to check.
        print(f"NEW - CHECK  {'':11} {v['cveID']:16} added {v['dateAdded']}  {v['vendorProject']} {v['product']}: {v['vulnerabilityName']}")

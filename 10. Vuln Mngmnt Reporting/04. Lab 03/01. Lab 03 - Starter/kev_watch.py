# kev_watch.py (version 2.1) - daily KEV watch for your lab register (420-D05-AB, Lab 3 Part 02).
# KEV = Known Exploited Vulnerabilities, the catalog of CISA (Cybersecurity and Infrastructure Security Agency).
# Python 3.10 or later, standard library only. Run it on your own computer, not inside the isolated lab network,
# after downloading the catalog: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
# Usage: python3 kev_watch.py register.csv known_exploited_vulnerabilities.json [days] [products.txt]
# This script only reads local files; it contacts no system. Legal Notice: see the lab guide.
# Import the CSV and JSON readers, the command-line arguments, the file check and the date tools.
import csv, json, sys, os, datetime as dt
# Stop with a short help text when the two file names are missing.
if len(sys.argv) < 3:
    # Print how to call the script, then leave.
    sys.exit("Usage: python3 kev_watch.py register.csv known_exploited_vulnerabilities.json [days] [products.txt]")
# Map every CVE number of the register to the finding IDs that use it (one CVE can appear in several rows).
reg = {}
# Read the register (the 20 columns of the course register; only "id" and "identifier" are used here).
for row in csv.DictReader(open(sys.argv[1], encoding="utf-8-sig", newline="")):
    # Keep only the rows identified by a CVE number (a CWE number or a baseline check cannot be in the catalog).
    if (row.get("identifier") or "").strip().upper().startswith("CVE-"):
        # Add the finding ID to the list of this CVE.
        reg.setdefault(row["identifier"].strip().upper(), []).append(row["id"].strip())
# Load the catalog: a JSON object with catalogVersion, count and the list "vulnerabilities".
kev = json.load(open(sys.argv[2], encoding="utf-8"))
# Look-back window for new entries: 1 day by default (the script runs every morning), or the number given.
days = int(sys.argv[3]) if len(sys.argv) > 3 else 1
# First day of the window.
since = dt.date.today() - dt.timedelta(days=days)
# File with the product names of FW01, WS01 and SRV01: one name per line, for example "windows" or "openssh".
pfile = sys.argv[4] if len(sys.argv) > 4 else "products.txt"
# Start with an empty watch list.
watch = []
# Read the product names when the file exists.
if os.path.exists(pfile):
    # Keep each non-empty line that is not a comment, in lower case.
    watch = [l.strip().lower() for l in open(pfile, encoding="utf-8") if l.strip() and not l.startswith("#")]
# Header line: which catalog, how many entries, when it was checked, how many products are watched.
print(f"KEV catalog {kev['catalogVersion']} - {kev['count']} entries - checked {dt.date.today()} - window {days} day(s) - {len(watch)} product name(s)")
# Warn when no product name was given: only the CVE numbers of the register are compared in that case.
if not watch:
    # Tell the reader which file is missing.
    print(f"NOTE         no product list ({pfile} not found or empty): new entries are not compared with your products")
# Count the lines printed for each of the two cases.
hits_register, hits_new = 0, 0
# Go through every entry of the catalog.
for v in kev["vulnerabilities"]:
    # Text used for the product match: vendor and product in lower case.
    names = (v["vendorProject"] + " " + v["product"]).lower()
    # Case 1: a CVE of the register is in the catalog - its row must follow the 7-day due date of a KEV entry.
    if v["cveID"].upper() in reg:
        # Print the finding IDs, the CVE, the date it was added and the product.
        print(f"IN REGISTER  {','.join(reg[v['cveID'].upper()]):11} {v['cveID']:16} added {v['dateAdded']}  {v['vendorProject']} {v['product']}")
        # Count this line.
        hits_register += 1
    # Case 2: a new entry names one of your products - check the system and open a row if it applies.
    elif dt.date.fromisoformat(v["dateAdded"]) >= since and any(w in names for w in watch):
        # Print it with its name so that the owner knows what to check.
        print(f"NEW - CHECK  {'':11} {v['cveID']:16} added {v['dateAdded']}  {v['vendorProject']} {v['product']}: {v['vulnerabilityName']}")
        # Count this line.
        hits_new += 1
# Closing line: the two totals, so that an empty result is also visible.
print(f"TOTAL        {hits_register} CVE(s) of the register in the catalog - {hits_new} new entry(ies) to check")

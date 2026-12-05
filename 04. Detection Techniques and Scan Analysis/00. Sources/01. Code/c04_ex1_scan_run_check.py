# =====================================================================================
# c04_ex1_scan_run_check.py  -  420-D05-AB Vulnerability Management - Class 4 - Example 1
# TASK: check that every scan task of AmberLoon's scan day (Saturday, December 5, 2026)
#       finished, ran inside its authorized window, reached every designated host and
#       logged in where a login was expected; write one verdict per task to a CSV file.
# LECTURE: Lesson 1 - Running the scans and proving that they ran correctly.
# USED LATER: Lab 1 Part 03 (part03/c04_scan_run_log.csv + "scope and windows" of
#       lab1_summary.md); Lab 3, Day 13 (the same check proves that the re-scans ran).
# DATA: c04_scan_runs.csv, copied by hand from the History tab of Nessus and Greenbone.
# LEGAL: authorized lab only, designated targets only - Cyber.SoHo Legal Notice v2.0,
#        sections 6.1, 6.4 and 7.6: https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# RUN:  python3 c04_ex1_scan_run_check.py      (Python 3.8 or later, no extra package)
# =====================================================================================
# The csv module reads and writes comma-separated files safely (quotes, commas in text).
import csv
# datetime turns the text "2026-12-05 09:02" into a time value we can compare.
from datetime import datetime, time
# The scan-day window agreed with the owner: Saturday, Dec. 5, 2026, 09:00 to 12:30.
DAY_START, DAY_END = datetime(2026, 12, 5, 9, 0), datetime(2026, 12, 5, 12, 30)
# Re-scans are allowed from Dec. 6 to Dec. 12, every day between 08:00 and 22:00 only.
RESCAN_FIRST, RESCAN_LAST, RESCAN_FROM, RESCAN_TO = 6, 12, time(8, 0), time(22, 0)
# NAS-01 runs its backups every night from 01:00 to 04:00: no scan may touch that window.
NAS_FROM, NAS_TO = time(1, 0), time(4, 0)
# This helper converts the text of a date and time column into a datetime value.
def when(text):
    # strptime reads the text with the exact pattern year-month-day hour:minute.
    return datetime.strptime(text, "%Y-%m-%d %H:%M")
# This function examines one row of the run table and returns the list of problems found.
def problems_of(row):
    # We start with an empty list; an empty list at the end means "no problem".
    found = []
    # Read the start and end times of the task.
    start, end = when(row["start"]), when(row["end"])
    # A re-scan task has a name that ends with "-R" (for example T3-R).
    rescan = row["task"].endswith("-R")
    # For a scan-day task, the whole run must sit inside 09:00-12:30 on December 5.
    if not rescan and (start < DAY_START or end > DAY_END):
        # Count how many minutes the run went past the end of the window.
        late = int((end - DAY_END).total_seconds() // 60)
        # Record the problem in words that the owner of the systems can understand.
        found.append(f"ended {late} min after the window (12:30)")
    # For a re-scan, the day must be Dec. 6 to 12 and the hours 08:00 to 22:00.
    if rescan and not (RESCAN_FIRST <= start.day <= RESCAN_LAST and RESCAN_FROM <= start.time() and end.time() <= RESCAN_TO):
        # A re-scan outside these hours is not authorized: it must be moved.
        found.append("outside 08:00-22:00")
    # Any task that includes NAS-01 (T3 and its re-scans) must avoid 01:00-04:00.
    if row["task"].startswith("T3") and start.time() < NAS_TO and end.time() > NAS_FROM:
        # Overlapping the backup window could slow down or break the backups.
        found.append("inside the NAS-01 backup window 01:00-04:00")
    # A planned task has not run yet, so host and login counts are not checked.
    if row["status"] == "planned":
        # Return now: the time rules above are the only ones that apply to a plan.
        return found
    # A task that did not finish has incomplete results: it must be run again.
    if row["status"] != "completed":
        # Keep the status word given by the scanner (for example "aborted").
        found.append(f"status {row['status']} - run it again")
    # Compare the number of designated hosts with the number really scanned.
    missing = int(row["hosts_targeted"]) - int(row["hosts_scanned"])
    # A missing host is a blind spot: nothing was checked on it.
    if missing > 0:
        # Report how many hosts are missing out of how many were designated.
        found.append(f"{missing} of {row['hosts_targeted']} hosts not scanned")
    # The login_failed column names the hosts where the credentialed login failed.
    if row["login_failed"]:
        # Without a login the local checks did not run on that host.
        found.append(f"login failed on {row['login_failed']}")
    # Give back the list of problems (possibly empty).
    return found
# Open the run table that the student copied from the scanners' History tabs.
with open("c04_scan_runs.csv", newline="", encoding="utf-8") as f:
    # DictReader gives each row as a dictionary: row["task"], row["start"], ...
    runs = list(csv.DictReader(f))
# Print a title line so the output can be pasted into the lab summary.
print("Scan-day check - AmberLoon Outfitters Inc. - 2026-12-05")
# The results list will become the rows of the output CSV file.
results = []
# Examine the rows one by one, in the order of the table.
for row in runs:
    # Ask the function above which problems this row has.
    issues = problems_of(row)
    # No problem: OK. A time rule broken on a plan: NOT ALLOWED. Anything else: CHECK.
    verdict = "OK" if not issues else ("NOT ALLOWED" if row["status"] == "planned" else "CHECK")
    # Show the task, the scanner, the hours, the verdict and the problems on one line.
    print(f"{row['task']:<5} {row['scanner']:<10} {row['start'][11:]}-{row['end'][11:]}  {verdict}" + (": " + "; ".join(issues) if issues else ""))
    # Keep the same information for the CSV file.
    results.append({"task": row["task"], "scanner": row["scanner"], "start": row["start"], "end": row["end"], "verdict": verdict, "problems": "; ".join(issues)})
# Count the verdicts for the summary line.
counts = {v: sum(r["verdict"] == v for r in results) for v in ("OK", "CHECK", "NOT ALLOWED")}
# Print the summary: this is the sentence that goes into lab1_summary.md.
print(f"Summary: {len(results)} rows - {counts['OK']} OK - {counts['CHECK']} to check - {counts['NOT ALLOWED']} not allowed")
# Write the verdicts to the evidence file of Lab 1 Part 03.
with open("c04_scan_run_log.csv", "w", newline="", encoding="utf-8") as f:
    # DictWriter writes dictionaries as rows, with a header taken from the field names.
    writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
    # The header row comes first.
    writer.writeheader()
    # Then one row per task and scanner.
    writer.writerows(results)
# Confirm where the file was saved.
print("Saved: c04_scan_run_log.csv")

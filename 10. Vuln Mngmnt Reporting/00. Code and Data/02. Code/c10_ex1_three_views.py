#!/usr/bin/env python3
# =====================================================================================
# c10_ex1_three_views.py  -  Class 10, Example 1 (Python 3)
# 420-D05-AB Vulnerability Management - Cyber.SoHo Educational Hub
#
# TASK
#   Read AmberLoon's vulnerability register (data/c10_register_dec18.csv, data cut-off
#   Friday December 18 2026 at 5:00 p.m.) and build three views of the SAME data:
#     1. out/c10_executive_view.md   - one page for the CEO: numbers, top open risks, decisions
#     2. out/c10_technical_tasks.csv - one task list per owner: what is left and by when
#     3. out/c10_audit_index.csv     - one evidence line per decided finding, for the auditor
#
# HOW IT RELATES TO THE LECTURE
#   Lesson 1 - "Who reads the report and why". The register is the single source of
#   truth; every reader receives a view built from it, so the numbers always match.
#
# WHERE THE RESULT IS USED LATER
#   Integrative Project Part 1 (today, Sat. Dec. 19): executive summary, remediation plan
#   and evidence appendix of report v0.1.  Lab 3 Part 02 (Wed. Jan. 6): the owners of the
#   task list become the contacts of the incident response plan update.  Lab 3 Part 03
#   (Tue. Jan. 12): the audit index is checked again after the re-scan.
#
# DATA
#   AmberLoon Outfitters Inc. is a fictional company. Every value is synthetic.
#
# LEGAL NOTICE
#   Educational material - Cyber.SoHo / Asen Grozdanov. (c) 2026 Cyber.SoHo. All rights
#   reserved. For use in an isolated, authorized lab environment only, against the targets
#   this exercise designates. This script reads a local file; it contacts no system.
#   Full terms: https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# Import the csv module of the standard library to read and write CSV (comma-separated values) files.
import csv
# Import the os module to create the output folder when it does not exist yet.
import os

# The data cut-off: every number in the three views is true "as of" this moment.
CUTOFF = "2026-12-18 17:00"
# The input file: the register, which is the single source of truth of the report.
REGISTER = "data/c10_register_dec18.csv"
# The folder that receives the three views.
OUTDIR = "out"
# The statuses that leave no work to an owner.
NO_WORK = {"Closed - verified", "False positive", "Risk accepted"}
# The statuses that the auditor must see with their evidence (the decided findings).
DECIDED = {"Closed - verified", "False positive", "Exception", "Risk accepted"}
# The statuses that are not confirmed vulnerabilities and are therefore not counted.
NOT_COUNTED = {"False positive", "Unconfirmed"}
# The next action of an owner for each status that still needs work.
NEXT = {"Open": "Apply the fix", "Scheduled": "Apply in the approved window then verify", "Mitigated": "Deploy the permanent fix", "Fixed - not verified": "Verify with an independent check", "Exception": "Keep the control in place and replace before the end date", "Unconfirmed": "Get the vendor answer then confirm or close"}


# Define a function that reads the register and returns its rows as dictionaries.
def read_register(path):
    # Open the file as UTF-8 text; newline="" lets the csv module handle line endings itself.
    with open(path, newline="", encoding="utf-8") as f:
        # DictReader uses the header line as keys, so row["status"] gives the status of a row.
        return list(csv.DictReader(f))


# Define a function that writes a list of dictionaries to a CSV file with the given columns.
def write_csv(path, columns, rows):
    # Open the output file for writing; "w" replaces an older version of the file.
    with open(path, "w", newline="", encoding="utf-8") as f:
        # DictWriter writes each dictionary as one line, in the order of the columns.
        w = csv.DictWriter(f, fieldnames=columns)
        # The first line of the file is the header with the column names.
        w.writeheader()
        # Write all the rows in one call.
        w.writerows(rows)


# Create the output folder; exist_ok=True avoids an error when the folder already exists.
os.makedirs(OUTDIR, exist_ok=True)
# Read the 18 entries of the register.
rows = read_register(REGISTER)
# Keep only the confirmed findings: false positives and unconfirmed entries are not vulnerabilities.
confirmed = [r for r in rows if r["status"] not in NOT_COUNTED]
# Print the title line with the cut-off, so every printout says when its numbers were true.
print(f"AmberLoon register - data cut-off {CUTOFF} - {len(rows)} entries - {len(confirmed)} confirmed findings")

# ---------- View 1: the executive view (CEO) ----------
# Count the confirmed findings that are closed and verified.
closed = [r for r in confirmed if r["status"] == "Closed - verified"]
# Add the risk points of all confirmed findings (risk = likelihood x impact, from Class 5).
total_risk = sum(int(r["risk"]) for r in confirmed)
# Add the risk points of the findings that are closed and verified.
closed_risk = sum(int(r["risk"]) for r in closed)
# The open risk is what remains: mitigated, scheduled or accepted items still carry their risk.
open_risk = total_risk - closed_risk
# Sort the confirmed findings that are not closed by risk, highest first, and keep the top five.
top = sorted([r for r in confirmed if r["status"] != "Closed - verified"], key=lambda r: -int(r["risk"]))[:5]
# Collect the findings that need a decision from management (the decision column is not empty).
decisions = [r for r in rows if r["decision"]]
# Start the Markdown text of the executive view with a title and the classification label.
md = [f"# AmberLoon - Vulnerability management - executive view", "", f"TLP:AMBER+STRICT - data cut-off {CUTOFF}", ""]
# Add the three numbers a manager needs first.
md += [f"- Confirmed vulnerabilities: **{len(confirmed)}** - closed and verified: **{len(closed)}**", f"- Open risk: **{open_risk}** of {total_risk} risk points ({100 * closed_risk / total_risk:.0f} % of the risk removed)", ""]
# Add a heading for the top open risks.
md += ["## Top 5 open risks", ""]
# Add one line per top risk: identifier, risk score, asset, title and status.
md += [f"{i}. {r['id']} ({r['risk']} points) - {r['asset']}: {r['title']} - status: {r['status']}" for i, r in enumerate(top, 1)]
# Add a heading for the decisions requested from management.
md += ["", "## Decisions requested", ""]
# Add one line per decision with the finding it belongs to.
md += [f"- **{r['id']}**: {r['decision']}" for r in decisions]
# Write the executive view as a Markdown file.
with open(os.path.join(OUTDIR, "c10_executive_view.md"), "w", encoding="utf-8") as f:
    # Join the lines with line breaks and end the file with one more line break.
    f.write("\n".join(md) + "\n")
# Print the summary of view 1.
print(f"[1] Executive view: {len(confirmed)} confirmed, {len(closed)} closed and verified, open risk {open_risk}/{total_risk}, {len(decisions)} decisions -> out/c10_executive_view.md")

# ---------- View 2: the technical view (owners) ----------
# Keep the entries that still need work and turn each one into a task line.
tasks = [{"owner": r["owner"], "id": r["id"], "asset": r["asset"], "next_action": NEXT[r["status"]], "due": r["due"] or "-", "priority": r["priority"] or "-", "status": r["status"]} for r in rows if r["status"] not in NO_WORK]
# Sort the tasks by owner, then by due date (entries without a date go last).
tasks.sort(key=lambda t: (t["owner"], t["due"] if t["due"] != "-" else "9999"))
# Write the task list as a CSV file that each owner can filter.
write_csv(os.path.join(OUTDIR, "c10_technical_tasks.csv"), ["owner", "id", "asset", "next_action", "due", "priority", "status"], tasks)
# Print the number of tasks of each owner, in alphabetical order of the owners.
for owner in sorted({t["owner"] for t in tasks}):
    # Count the tasks of this owner.
    n = sum(1 for t in tasks if t["owner"] == owner)
    # Print one line per owner.
    print(f"[2] {owner}: {n} task(s)")
# Print the summary of view 2.
print(f"[2] Technical view: {len(tasks)} tasks -> out/c10_technical_tasks.csv")

# ---------- View 3: the audit view (auditor) ----------
# Start an empty list for the evidence lines.
audit = []
# Look at every entry of the register.
for r in rows:
    # Only decided findings (closed, false positive, exception, accepted) need proof for the auditor.
    if r["status"] not in DECIDED:
        # Skip the entries that are still in progress.
        continue
    # The decision date is the verification date, or the date written in the record.
    when = r["verified"] or "see record"
    # Evidence is acceptable when it is specific: at least 25 characters and at least one digit (a date or a version).
    ok = len(r["evidence"]) >= 25 and any(c.isdigit() for c in r["evidence"])
    # Add one evidence line for this finding.
    audit.append({"id": r["id"], "status": r["status"], "date": when, "record": r["record"] or "-", "evidence": r["evidence"], "evidence_ok": "yes" if ok else "NO"})
# Write the audit index as a CSV file.
write_csv(os.path.join(OUTDIR, "c10_audit_index.csv"), ["id", "status", "date", "record", "evidence", "evidence_ok"], audit)
# Count the evidence lines that fail the test.
weak = [a["id"] for a in audit if a["evidence_ok"] == "NO"]
# Print the summary of view 3.
print(f"[3] Audit view: {len(audit)} decided findings, weak evidence: {len(weak)} {weak} -> out/c10_audit_index.csv")
# Print the control line: the three views come from one register, so their totals must agree.
print(f"Check: {len(closed)} closed in view 1 = {sum(1 for a in audit if a['status'] == 'Closed - verified')} closed in view 3 -> {'OK' if len(closed) == sum(1 for a in audit if a['status'] == 'Closed - verified') else 'MISMATCH'}")

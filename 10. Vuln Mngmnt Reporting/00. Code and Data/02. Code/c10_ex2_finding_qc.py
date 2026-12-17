#!/usr/bin/env python3
# =====================================================================================
# c10_ex2_finding_qc.py  -  Class 10, Example 2 (Python 3)
# 420-D05-AB Vulnerability Management - Cyber.SoHo Educational Hub
#
# TASK
#   Check the quality of the "detailed findings" table of report v0.1 before it leaves the
#   team. The table (data/c10_report_findings_draft.csv) was copied by hand from the
#   register on Friday at 4:50 p.m. Each entry is tested against ten rules of the anatomy
#   of a finding (Lesson 2) and compared with the register (data/c10_register_dec18.csv),
#   which is the single source of truth. Result: out/c10_finding_qc.csv (one line per
#   problem) and a short summary on the screen.
#
# HOW IT RELATES TO THE LECTURE
#   Lesson 2 - "The anatomy of a finding". Every entry needs the same fields, a status
#   taken from the agreed vocabulary, a CVSS score with its version, an owner and a due
#   date for open work, and proof for every "Closed - verified".
#
# WHERE THE RESULT IS USED LATER
#   Integrative Project Part 1 (today): run it on your own findings table before you hand
#   in report v0.1.  Integrative Project Part 2 (Wed. Jan. 13) and the final report (Sun.
#   Jan. 17): run it again.  Lab 3 Part 03 (Tue. Jan. 12): it checks the register updated
#   after the re-scan.
#
# DATA
#   AmberLoon Outfitters Inc. is a fictional company. Every value is synthetic.
#
# LEGAL NOTICE
#   Educational material - Cyber.SoHo / Asen Grozdanov. (c) 2026 Cyber.SoHo. All rights
#   reserved. For use in an isolated, authorized lab environment only, against the targets
#   this exercise designates. This script reads local files; it contacts no system.
#   Full terms: https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# Import the csv module to read the two input files and write the result file.
import csv
# Import the os module to create the output folder.
import os
# Import date to compare due dates with the data cut-off.
from datetime import date

# The data cut-off of report v0.1.
CUTOFF = date(2026, 12, 18)
# The draft table written by hand for the report.
DRAFT = "data/c10_report_findings_draft.csv"
# The register: the single source of truth that the draft must match.
REGISTER = "data/c10_register_dec18.csv"
# The result file: one line per problem found.
RESULT = "out/c10_finding_qc.csv"
# The agreed status vocabulary of AmberLoon's reports (Lesson 2).
STATUSES = ["Open", "Scheduled", "Mitigated", "Fixed - not verified", "Closed - verified", "Exception", "Risk accepted", "False positive", "Unconfirmed"]
# The fields that every entry must contain, whatever its status.
REQUIRED = ["id", "asset", "title", "identifier", "status"]
# The fields that must be identical in the draft and in the register.
MUST_MATCH = ["status", "risk", "priority", "due", "owner"]


# Define a function that reads a CSV file and returns a list of dictionaries.
def read(path):
    # Open the file as UTF-8 text.
    with open(path, newline="", encoding="utf-8") as f:
        # Return every line as a dictionary keyed by the header names.
        return list(csv.DictReader(f))


# Define a function that turns "YYYY-MM-DD" into a date, or returns None for an empty value.
def to_date(text):
    # An empty field has no date.
    if not text:
        # None means "no date".
        return None
    # fromisoformat reads the ISO 8601 format used everywhere in the register.
    return date.fromisoformat(text)


# Read the draft table.
draft = read(DRAFT)
# Read the register and index it by identifier, so that register["F-11"] gives the true entry.
register = {r["id"]: r for r in read(REGISTER)}
# Start an empty list of problems.
problems = []


# Define a function that records one problem: entry, rule number, level and message.
def report(entry, rule, level, message):
    # Add the problem as a dictionary, ready to be written to the CSV file.
    problems.append({"id": entry["id"], "rule": rule, "level": level, "message": message})


# Test every entry of the draft against the ten rules.
for e in draft:
    # R1 (error): the required fields must not be empty.
    for field in REQUIRED:
        # A field that is empty or only spaces is missing.
        if not e[field].strip():
            # Record the missing field.
            report(e, "R1", "ERROR", f"required field '{field}' is empty")
    # R2 (error): the status must come from the agreed vocabulary.
    if e["status"] not in STATUSES:
        # Record the unknown status and show the allowed values.
        report(e, "R2", "ERROR", f"status '{e['status']}' is not in the vocabulary")
    # R3 (error): a CVSS score without its version cannot be checked (3.1 and 4.0 differ).
    if e["cvss"] and not e["cvss_version"]:
        # Record the missing version.
        report(e, "R3", "ERROR", f"CVSS {e['cvss']} has no version")
    # The work is finished for these statuses; R4 and R10 do not apply to them.
    finished = e["status"] in ("Closed - verified", "False positive", "Unconfirmed") or e["status"].startswith("Closed")
    # R4 (error): open work needs an owner (who) and a due date (by when).
    if not finished and not e["owner"]:
        # Record the missing owner.
        report(e, "R4", "ERROR", "open work without an owner")
    # R4 continued: the due date is checked separately so that both problems are listed.
    if not finished and not e["due"]:
        # Record the missing due date.
        report(e, "R4", "ERROR", "open work without a due date")
    # R5 (error): "Closed" needs a verification date - nothing is closed without an independent check.
    if e["status"].startswith("Closed") and not e["verified"]:
        # Record the closure that has no verification.
        report(e, "R5", "ERROR", "closed without a verification date")
    # R6 (error): an exception or a risk acceptance needs its signed record (EX-... or AC-...).
    if e["status"] in ("Exception", "Risk accepted") and not e["record"].startswith(("EX-", "AC-")):
        # Record the missing record.
        report(e, "R6", "ERROR", "exception or acceptance without its EX-/AC- record")
    # R7 (error): every field that is filled in must match the register.
    for field in MUST_MATCH:
        # Compare only the fields that the draft fills in (a missing field is already reported by R4).
        if e[field] and e[field] != register[e["id"]][field]:
            # Record the difference and show both values.
            report(e, "R7", "ERROR", f"{field} '{e[field]}' differs from the register '{register[e['id']][field]}'")
    # R8 (warning): evidence must be specific - at least 25 characters and a date or version number.
    if len(e["evidence"]) < 25 or not any(c.isdigit() for c in e["evidence"]):
        # Record the vague evidence.
        report(e, "R8", "WARNING", f"evidence '{e['evidence']}' is too vague")
    # Turn the due date into a real date for the last two rules.
    due = to_date(e["due"])
    # R9 (warning): open work due within 3 days of the cut-off is at risk of being late.
    if due and not finished and 0 <= (due - CUTOFF).days <= 3:
        # Record the item that is due soon.
        report(e, "R9", "WARNING", f"due in {(due - CUTOFF).days} day(s) and not closed")
    # R10 (warning): open work past its due date needs an exception record.
    if due and not finished and due < CUTOFF and not e["record"].startswith("EX-"):
        # Record the late item without an exception.
        report(e, "R10", "WARNING", f"{(CUTOFF - due).days} day(s) late without an exception")

# Create the output folder if needed.
os.makedirs("out", exist_ok=True)
# Open the result file for writing.
with open(RESULT, "w", newline="", encoding="utf-8") as f:
    # One CSV line per problem, with four columns.
    w = csv.DictWriter(f, fieldnames=["id", "rule", "level", "message"])
    # Write the header line.
    w.writeheader()
    # Write all the problems.
    w.writerows(problems)

# Print every problem, one per line, in the order of the draft.
for p in problems:
    # The level comes first so that errors stand out on the screen.
    print(f"{p['level']:<7} {p['id']:<5} {p['rule']:<4} {p['message']}")
# Collect the identifiers of the entries that have at least one error.
failed = sorted({p["id"] for p in problems if p["level"] == "ERROR"})
# Count the errors and the warnings.
errors = sum(1 for p in problems if p["level"] == "ERROR")
# Warnings do not block the report but must be read by the analyst.
warnings = sum(1 for p in problems if p["level"] == "WARNING")
# Print the summary line.
print(f"Summary: {len(draft) - len(failed)} of {len(draft)} entries pass; {len(failed)} entries {failed} have {errors} errors; {warnings} warnings -> {RESULT}")
# Print the decision rule of the team: a report with errors does not leave the team.
print("Decision: " + ("FIX THE DRAFT before it goes to the CEO" if errors else "READY to send"))

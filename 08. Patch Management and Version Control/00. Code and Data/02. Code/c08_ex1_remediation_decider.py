# ---------------------------------------------------------------------------
# 420-D05-AB Vulnerability Management - Class 8 (Tue., Dec. 15, 2026)
# Example 1 - Remediation decision engine (Python 3)
#
# TASK: read AmberLoon's findings register (18 rows: F-01 to F-12, N-01 to
# N-06), decide for every row which corrective measure applies (PATCH,
# CODE-FIX, CONFIGURE, MITIGATE, ACCEPT, VALIDATE or CLOSE), check whether the
# row is already past its due date and whether the holiday change freeze
# blocks it, print one decision per row and save the decisions to
# out/c08_remediation_decisions.csv.
#
# HOW IT RELATES TO THE LECTURE: Lesson 1 - a corrective measure is chosen
# from facts: is there a vendor fix, what kind of fix is it, is the system
# still supported, is the finding confirmed. Remediation removes the flaw,
# mitigation lowers the risk while the flaw is still there, acceptance is a
# signed decision. The script writes those rules as code.
#
# LATER USE: the CSV is the work list of Lab 2 Part 02 (patching, tonight)
# and Part 03 (hardening, Dec. 16); the report of Day 10 copies it into the
# section "Corrective measures"; Lab 3 Part 03 (Jan. 12) re-tests every row.
#
# RUN: python3 c08_ex1_remediation_decider.py   (Python 3.8 or later, no
# extra library). Fictional company and data. Use only in the authorized lab
# (Cyber.SoHo Legal Notice v2.0, sections 6.1 and 7.4):
# https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# ---------------------------------------------------------------------------

# The csv module reads and writes comma-separated files safely (it handles commas inside quotes).
import csv
# The datetime module gives the date type, so that due dates can be compared and subtracted.
from datetime import date
# Counter counts how many rows received each decision, for the summary at the end.
from collections import Counter
# Path builds file paths that work on Linux, macOS and Windows.
from pathlib import Path

# TODAY is the date of the class; every "late" calculation is made against this date.
TODAY = date(2026, 12, 15)
# The holiday change freeze starts on Dec. 19, 2026 (no changes on frozen assets from this day).
FREEZE_START = date(2026, 12, 19)
# The freeze ends on Jan. 4, 2027 (changes are allowed again from Jan. 5).
FREEZE_END = date(2027, 1, 4)
# Only these two assets are frozen (decision of the owners, Class 5).
FROZEN_ASSETS = {"WEB-01", "DB-01"}
# REGISTER is the input file: the register as it stands on the morning of Dec. 15.
REGISTER = Path("data") / "c08_register_dec15.csv"
# OUTPUT is the result file that Lab 2 uses as its work list.
OUTPUT = Path("out") / "c08_remediation_decisions.csv"
# PATCH_KINDS lists the fix types that a vendor delivers as an update: they are applied by patching.
PATCH_KINDS = {"package", "library", "os-update", "app-update", "firmware"}
# NEXT_STEP tells, for each decision, where the work is done in the course.
NEXT_STEP = {
    # PATCH rows are done tonight in Lab 2 Part 02.
    "PATCH": "Lab 2 Part 02 (tonight, Dec. 15)",
    # CODE-FIX rows go to the developer; the fix is re-tested in Lab 3.
    "CODE-FIX": "developer ticket; re-test in Lab 3 Part 03 (Jan. 12)",
    # CONFIGURE rows are hardening changes, done in Lab 2 Part 03.
    "CONFIGURE": "Lab 2 Part 03 (Dec. 16)",
    # MITIGATE rows get a compensating control (isolation) in Lab 2 Part 03 and stay in the exception file.
    "MITIGATE": "Lab 2 Part 03 isolation + exception file",
    # ACCEPT rows need the owner's signature on a risk acceptance form.
    "ACCEPT": "risk acceptance form, Lab 2 Part 03",
    # VALIDATE rows are checked against the vendor's advisory before any change.
    "VALIDATE": "vendor advisory first (Lab 2 Part 01, N-06)",
    # CLOSE rows are false positives: the evidence is kept, nothing is changed.
    "CLOSE": "register: closed, evidence kept",
}


# decide() applies the decision rules of Lesson 1 to one row and returns (decision, reason).
def decide(row):
    # A false positive is not a vulnerability: nothing is changed, the proof is kept in the register.
    if row["status"] == "false positive":
        # The reason sentence is printed next to the decision so that a reader understands it.
        return "CLOSE", "false positive: keep the evidence, change nothing"
    # An unconfirmed finding is validated first, because a change made on a wrong finding is wasted work.
    if row["status"] == "unconfirmed":
        # The vendor's advisory for the installed release decides whether the finding is real.
        return "VALIDATE", "confirm with the vendor advisory before any change"
    # If the vendor will never publish a fix (end of support), the only options are to mitigate or replace.
    if row["vendor_support"] == "no":
        # Mitigation lowers the risk while the flaw stays; the exception records the owner's decision.
        return "MITIGATE", "no vendor fix: compensating control + exception"
    # A fix delivered by the vendor as a package, library, OS update, application update or firmware is a patch.
    if row["fix_kind"] in PATCH_KINDS:
        # Remediation by patching removes the flaw itself.
        return "PATCH", "remediate: apply the vendor fix"
    # A flaw in AmberLoon's own code can only be removed by a change in that code.
    if row["fix_kind"] == "code":
        # The developer writes the fix; the interim control stays until the fix is deployed.
        return "CODE-FIX", "remediate: developer changes the code"
    # A setting that creates the weakness is removed by changing the configuration.
    if row["fix_kind"] == "config":
        # Hardening is remediation by configuration (Day 9).
        return "CONFIGURE", "remediate: change the configuration"
    # A low risk with a cheap optional setting can be accepted by the owner, in writing.
    if row["fix_kind"] == "accept-or-config":
        # Acceptance is valid only with a signature, a reason and a review date.
        return "ACCEPT", "low risk: signed acceptance or a setting"
    # Any row that matches no rule is sent back to the analyst instead of being guessed.
    return "REVIEW", "no rule matched: ask the analyst"


# lateness() compares the due date with TODAY and reports the number of days late and the exception status.
def lateness(row):
    # Rows without a due date (false positive, unconfirmed) cannot be late.
    if not row["due"]:
        # Zero days late and an empty note.
        return 0, ""
    # date.fromisoformat turns the text "2026-12-08" into a real date that can be compared.
    due = date.fromisoformat(row["due"])
    # A row is late only when its due date is already in the past.
    if due >= TODAY:
        # Not late: zero days and no note.
        return 0, ""
    # Subtracting two dates gives a time span; .days keeps the whole number of days.
    days = (TODAY - due).days
    # An exception record starts with "EXC-" in the interim_control column (written in Lab 2 Part 01).
    if row["interim_control"].startswith("EXC-"):
        # The record exists: the late row is documented and has a compensating control.
        return days, row["interim_control"].split(":")[0] + " on file"
    # No record: the analyst must write one today.
    return days, "EXCEPTION NEEDED"


# freeze_note() warns when a change on a frozen asset would fall inside the holiday change freeze.
def freeze_note(row, decision):
    # Only changes count; CLOSE, VALIDATE and ACCEPT do not modify the system.
    if decision not in ("PATCH", "CODE-FIX", "CONFIGURE", "MITIGATE"):
        # No change, so the freeze does not apply.
        return ""
    # Only WEB-01 and DB-01 are frozen.
    if row["asset"] not in FROZEN_ASSETS or not row["due"]:
        # Other assets can be changed during the holidays.
        return ""
    # The due date decides whether the work must happen before the freeze.
    due = date.fromisoformat(row["due"])
    # A due date inside the freeze means the change must be finished before Dec. 19.
    if FREEZE_START <= due <= FREEZE_END:
        # The owner can still approve an emergency change, which is written in the note.
        return "inside the freeze: finish before Dec. 19 or emergency change"
    # A due date after the freeze leaves time to work after Jan. 4.
    if due > FREEZE_END:
        # The plan simply avoids the frozen weeks.
        return "plan after Jan. 4 (freeze)"
    # A due date before the freeze needs no special note.
    return ""


# main() reads the register, decides every row, prints the result and writes the CSV.
def main():
    # The header line tells the reader what is about to be printed.
    print(f"AmberLoon - remediation decisions on {TODAY} (register: {REGISTER})")
    # The file is opened with utf-8 so that accented letters are read correctly.
    with REGISTER.open(newline="", encoding="utf-8") as handle:
        # DictReader turns every line into a dictionary whose keys are the column names.
        rows = list(csv.DictReader(handle))
    # The number of rows is printed so that a missing line in the input is noticed at once.
    print(f"Loaded {len(rows)} findings")
    # results collects one output dictionary per finding.
    results = []
    # The loop handles the findings one by one, in register order.
    for row in rows:
        # The decision rules return the measure and the reason.
        decision, reason = decide(row)
        # The lateness check returns the days late and the exception status.
        late_days, exception = lateness(row)
        # The freeze check returns a warning text or an empty string.
        note = freeze_note(row, decision)
        # The late flag is printed only when the row is late, to keep the line short.
        late_txt = f"LATE {late_days} d ({exception})" if late_days else "on time"
        # One summary line per finding: id, asset, priority, due date, decision and reason.
        print(f"{row['id']:5} {row['asset']:8} {row['priority']:2} due {row['due'] or '-':10} {decision:9} {reason}")
        # A second, indented line gives the fix target, the lateness and the freeze note.
        print(f"      fix: {row['fix_target']} | {late_txt}{' | ' + note if note else ''}")
        # The output dictionary keeps every value that the lab will need.
        results.append({
            # The finding identifier links the row back to the register.
            "id": row["id"],
            # The asset tells where the work happens.
            "asset": row["asset"],
            # The priority (P1-P4) decides the order of the work.
            "priority": row["priority"],
            # The due date is the deadline from AmberLoon's policy.
            "due": row["due"],
            # The decision is one of the seven measures.
            "decision": decision,
            # The reason explains the decision in one sentence.
            "reason": reason,
            # The fix target says what "fixed" means (version or setting).
            "fix_target": row["fix_target"],
            # Days late on Dec. 15 (0 = on time).
            "late_days": late_days,
            # Exception status for late rows.
            "exception": exception,
            # Freeze warning for WEB-01 and DB-01.
            "freeze_note": note,
            # Where the work is done in the course.
            "next_step": NEXT_STEP.get(decision, "analyst review"),
        })
    # Counter counts the decisions so that the summary can show the size of each kind of work.
    totals = Counter(r["decision"] for r in results)
    # The summary line lists each decision with its count, in a fixed order.
    print("Summary: " + ", ".join(f"{k} {totals[k]}" for k in NEXT_STEP if totals[k]))
    # The late rows are listed because each one must have an exception record on file.
    late = [r["id"] for r in results if r["late_days"]]
    # The list is printed with its size.
    print(f"Late on {TODAY}: {len(late)} rows -> {', '.join(late)}")
    # The parent folder "out" is created if it does not exist yet (no error if it does).
    OUTPUT.parent.mkdir(exist_ok=True)
    # The output file is opened for writing; newline="" avoids blank lines on Windows.
    with OUTPUT.open("w", newline="", encoding="utf-8") as handle:
        # DictWriter writes dictionaries as rows, using the keys of the first result as the header.
        writer = csv.DictWriter(handle, fieldnames=list(results[0].keys()))
        # The header row names the columns.
        writer.writeheader()
        # All result rows are written in one call.
        writer.writerows(results)
    # The last line confirms where the work list was saved.
    print(f"Saved {len(results)} decisions to {OUTPUT}")


# This test makes the script run main() only when it is started directly (not when it is imported).
if __name__ == "__main__":
    # Start the program.
    main()

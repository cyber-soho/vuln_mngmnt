#!/usr/bin/env python3
# =====================================================================================
# c09_ex2_disable_planner.py  -  Example 2, Class 9 (Wed., Dec. 16, 2026)
# 420-D05-AB Vulnerability Management - Cyber.SoHo Educational Hub
#
# TASK     For 10 components found on AmberLoon's lab systems, decide REMOVE, DISABLE,
#          SCHEDULE, KEEP + RESTRICT or NONE from the business need and 30 days of usage
#          evidence; write the plan and ready-to-review scripts with their rollback.
# LESSON   Lesson 2 - disabling vulnerable components: least functionality, remove versus
#          disable, dependencies, rollback, impact on operations (EZ05 3.2, 4.2).
# LATER    out/c09_disable_plan.csv + out/scripts/ -> Lab 2 Part 03 (configs/, committed to
#          Git; proofs in hardening_evidence.md); Lab 3 Part 03 checks the change of Dec. 20.
# RUN      python3 c09_ex2_disable_planner.py
# LEGAL    The generated commands are for the designated lab systems only; read them before
#          you run them. Cyber.SoHo Legal Notice, sections 6-7:
#          https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# csv reads and writes comma-separated files.
import csv
# json reads the file of commands prepared by the IT team.
import json
# os builds folder names that work on Windows, macOS and Linux.
import os
# Counter counts how many components receive each decision.
from collections import Counter

# Work from the folder of the script, so that data/ and out/ are found wherever it is started from.
os.chdir(os.path.dirname(os.path.abspath(__file__)))
# The inventory: one line per component, with its state, its business need and its use in 30 days.
INVENTORY = "data/c09_components.csv"
# The commands to apply, verify and roll back each component, prepared by the IT team.
ACTIONS = "data/c09_component_actions.json"
# The plan written by this script.
PLAN = "out/c09_disable_plan.csv"
# The folder of the generated scripts and checklists.
SCRIPTS = "out/scripts"
# The 30-day window of the usage evidence (it ends on the day of the inventory).
WINDOW = ("2026-11-16", "2026-12-15")
# States that mean "the component is active on the system".
ACTIVE = {"enabled", "running", "present"}


# decide() applies AmberLoon's five rules, in this order, and returns (decision, reason).
def decide(c):
    # Rule 1 - the component is already off or absent: nothing to do.
    if c["state"] not in ACTIVE:
        # Return the decision and a short reason that will be printed and saved.
        return "NONE", "already " + c["state"] + " - compliant"
    # Rule 2 - the business needs it: keep it, harden it and limit who can reach it (Lesson 3).
    if c["business_need"] != "none":
        # The reason names the need, so the reader knows why it stays.
        return "KEEP + RESTRICT", "needed for " + c["business_need"] + " - keep it, restrict access"
    # Rule 3 - nobody should need it, but the evidence shows a user: fix that user first, then schedule.
    if int(c["used_30d"]) > 0:
        # The dependency column says what must happen before the change.
        return "SCHEDULE", "still used (" + c["evidence"] + ") - after: " + c["dependency"]
    # Rule 4 - not needed, not used, and it will never be needed again: delete the code.
    if c["removable"] == "yes":
        # Removal leaves nothing to exploit.
        return "REMOVE", "not needed, not used, never needed again - delete the code"
    # Rule 5 - not needed and not used, but it cannot be removed: stop it from running.
    return "DISABLE", "not needed, not used - stop it, keep the rollback ready"


# Read the inventory into a list of dictionaries (one dictionary per line, keys from the header).
with open(INVENTORY, newline="", encoding="utf-8") as fh:
    # DictReader uses the first line as the names of the columns.
    components = list(csv.DictReader(fh))
# Read the commands into a dictionary indexed by component id.
with open(ACTIONS, encoding="utf-8") as fh:
    # json.load turns the JSON text into Python dictionaries and lists.
    actions = json.load(fh)

# Announce what was loaded: number of components, number of hosts, evidence window.
hosts = sorted({c["host"] for c in components})
# One line of output with the size of the job.
print(f"LOAD | {len(components)} components | {len(hosts)} hosts | evidence {WINDOW[0]} to {WINDOW[1]}")

# Decide for every component, print the decision, and keep everything in the list "plan".
plan = []
# Loop over the components in the order of the inventory.
for c in components:
    # Apply the five rules.
    decision, reason = decide(c)
    # The commands of this component (empty lists when nothing has to be done).
    a = actions.get(c["id"], {"shell": "none", "now": [], "verify": [], "rollback": []})
    # When the change waits for a dependency, its date is the dependency; otherwise it is tonight.
    when = c["dependency"] if decision == "SCHEDULE" else ("tonight" if decision in ("REMOVE", "DISABLE", "KEEP + RESTRICT") else "-")
    # Print the decision line: component, need, use in 30 days, decision, reason.
    print(f"DECIDE | {c['id']} | {c['host']} | {c['component']} | need: {c['business_need']} | used: {c['used_30d']} | {decision} | {reason}")
    # Keep the row for the plan file (the command lists are joined with " ; ").
    plan.append(dict(id=c["id"], host=c["host"], component=c["component"], decision=decision, reason=reason, when=when,
                     # The kind of shell decides the type of script generated later (PowerShell, Bash or checklist).
                     shell=a["shell"], commands=" ; ".join(a["now"]), verify=" ; ".join(a["verify"]),
                     # The rollback and the risk note complete the row.
                     rollback=" ; ".join(a["rollback"]), risk=c["risk"]))

# Measure the attack surface: active components that the business does not need.
before = [p for p, c in zip(plan, components) if c["state"] in ACTIVE and c["business_need"] == "none"]
# After tonight, the removed and disabled ones are off; only the scheduled ones remain.
tonight = [p for p in before if p["decision"] == "SCHEDULE"]
# Print the attack-surface line (the number that goes into the report).
print(f"SURFACE | enabled without a business need: {len(before)} before | {len(tonight)} after tonight"
      # The second part of the line names the scheduled components and the date when the count reaches zero.
      f" ({', '.join(p['id'] for p in tonight)} scheduled) | 0 after {WINDOW[1][:4]}-12-20")

# Create the output folders (exist_ok avoids an error when they already exist).
os.makedirs(SCRIPTS, exist_ok=True)
# The file extension and the comment sign of each kind of script.
KINDS = {"powershell": (".ps1", "#"), "bash": (".sh", "#"), "printer": ("_checklist.txt", "-"), "firewall": ("_checklist.txt", "-")}

# Write one change script and one rollback script per host (grouped by the kind of shell).
for host in hosts:
    # The rows of this host that require an action.
    rows = [p for p in plan if p["host"] == host and p["decision"] != "NONE"]
    # Hosts with nothing to do get no script.
    if not rows:
        # continue jumps to the next host.
        continue
    # Group the rows of the host by shell (powershell, bash, printer, firewall).
    for shell in sorted({p["shell"] for p in rows}):
        # The extension and comment sign for this shell.
        ext, sign = KINDS[shell]
        # The names of the two files, for example FS-01_c09_changes.ps1 and FS-01_c09_rollback.ps1.
        base = os.path.join(SCRIPTS, f"{host}_c09_{shell}")
        # Prepare the header that every generated file starts with.
        head = [f"{sign} {host} - generated by c09_ex2_disable_planner.py - REVIEW BEFORE RUNNING",
                # The second header line repeats the lab rules.
                f"{sign} Lab systems only (Cyber.SoHo Legal Notice, sections 6-7). Snapshot first. Commit to Git after."]
        # Build the change file and the rollback file line by line.
        change, back = list(head), list(head)
        # Add one block per component: a title line, then its commands.
        for p in [r for r in rows if r["shell"] == shell]:
            # The title tells which component, which decision and when.
            title = f"{sign} {p['id']} {p['component']} -> {p['decision']} ({p['when']})"
            # The commands; a SCHEDULED change is written as comments so that it cannot run before its date.
            cmds = p["commands"].split(" ; ")
            # Prefix every line of a scheduled change with the sign and the reminder of the date.
            if p["decision"] == "SCHEDULE":
                # The list comprehension rewrites each command as a comment line.
                cmds = [f"{sign} [SCHEDULED - run only after: {p['when']}] {x}" for x in cmds]
            # The change block: the title, the commands, then the verification as comments to run afterwards.
            change += ["", title] + cmds + [f"{sign} VERIFY: " + v for v in p["verify"].split(" ; ") if v]
            # The rollback block: the commands that return to the previous state.
            back += ["", title] + p["rollback"].split(" ; ")
        # Choose the file names: checklists have one file, scripts have a change file and a rollback file.
        if shell in ("printer", "firewall"):
            # A checklist is one text file with the change, the check and the way back.
            path = base + ext
            # Write it with Windows line ends so that Notepad shows it correctly.
            open(path, "w", encoding="utf-8", newline="\r\n").write("\n".join(change + ["", f"{sign} ROLLBACK:"] + back[2:]) + "\n")
            # Report the file and the number of components it covers.
            n = len([r for r in rows if r["shell"] == shell])
            # The plural is added only when there is more than one component.
            print(f"WRITE | {path} | {n} component{'s' if n != 1 else ''}")
        # Any other shell (PowerShell or Bash) gets a change script and a rollback script.
        else:
            # Two files: the change script and its rollback script.
            for suffix, lines in (("changes", change), ("rollback", back)):
                # The final name, for example out/scripts/DC-01_c09_powershell_changes.ps1.
                path = f"{base}_{suffix}{ext}"
                # Write the lines; PowerShell files get Windows line ends.
                open(path, "w", encoding="utf-8", newline="\r\n" if ext == ".ps1" else "\n").write("\n".join(lines) + "\n")
            # Count the components of the pair of files.
            n = len([r for r in rows if r["shell"] == shell])
            # Report the pair of files.
            print(f"WRITE | {base}_changes{ext} + rollback | {n} component{'s' if n != 1 else ''}")

# Save the plan as a CSV file (one row per component, all the columns of the dictionaries).
with open(PLAN, "w", newline="", encoding="utf-8") as fh:
    # DictWriter writes the header from the keys of the first row.
    w = csv.DictWriter(fh, fieldnames=list(plan[0].keys()))
    # Header line.
    w.writeheader()
    # All the rows.
    w.writerows(plan)
# Count the decisions and print the closing line.
count = Counter(p["decision"] for p in plan)
# The closing line gives the file name and the number of each decision.
print(f"SAVED | {PLAN} | {len(plan)} rows | " + " | ".join(f"{k} {count.get(k, 0)}" for k in ("REMOVE", "DISABLE", "SCHEDULE", "KEEP + RESTRICT", "NONE")))

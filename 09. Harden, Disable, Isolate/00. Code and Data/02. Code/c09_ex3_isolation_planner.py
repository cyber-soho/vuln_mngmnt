#!/usr/bin/env python3
# =====================================================================================
# c09_ex3_isolation_planner.py  -  Example 3, Class 9 (Wed., Dec. 16, 2026)
# 420-D05-AB Vulnerability Management - Cyber.SoHo Educational Hub
#
# TASK     Apply six approved changes to the rules of the firewall FW-01 (remove R1, R3, R4,
#          R6; narrow R8; replace R9 by an allow list) and, after each change, recalculate
#          the services published to the Internet, the extra paths and what the warehouse
#          computers (Windows 10, finding F-10) can still reach.
# LESSON   Lesson 3 - isolating vulnerable components: segmentation, default deny, allow
#          list, compensating controls (EZ05 3.4, 4.2).
# LATER    out/fw01_rules_before.csv, out/fw01_rules_after.csv, out/c05_exposure_after.csv
#          -> Lab 2 Part 03 (three of the six deliverables); rule R9c -> Lab 3 Part 01 alert;
#          Lab 3 Part 03 tests the compensating controls of exception EX-F-10 again.
# RUN      python3 c09_ex3_isolation_planner.py
# LEGAL    Rule files of the designated lab firewall only. Test the result only from the
#          designated positions. Cyber.SoHo Legal Notice, sections 6-7:
#          https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# csv reads and writes the rule and service files.
import csv
# os finds the folder of the script and creates the output folder.
import os
# shutil copies the "before" rule file into out/ unchanged.
import shutil

# Work from the folder of the script so that data/ and out/ are always found.
os.chdir(os.path.dirname(os.path.abspath(__file__)))
# The zones that can be the SOURCE of a connection, from the least trusted to the most trusted.
ZONES = ["Internet", "Warehouse", "DMZ", "Office", "Servers", "Admin"]
# Trust level of each zone (a lower number = less trusted); Edge is the firewall itself.
TRUST = {"Internet": 0, "Warehouse": 1, "DMZ": 1, "Office": 2, "Servers": 3, "Edge": 3, "Admin": 4}


# read_csv() returns the lines of a CSV file as a list of dictionaries.
def read_csv(path):
    # Open the file as UTF-8 text; newline="" lets the csv module handle line ends.
    with open(path, newline="", encoding="utf-8") as fh:
        # DictReader uses the header line for the keys.
        return list(csv.DictReader(fh))


# first_match() returns the first rule that applies to a connection: rules are read in order.
def first_match(rules, src, svc):
    # Examine each rule from top to bottom.
    for r in rules:
        # The source matches when the rule names the zone or says "any".
        src_ok = r["from"] in (src, "any")
        # The destination matches when the rule names the host, the zone of the host, or "any".
        dst_ok = r["to"] in (svc["host"], svc["zone"], "any")
        # The port matches when the rule says "any" or lists the port between | signs.
        port_ok = r["port"] == "any" or svc["port"] in r["port"].split("|")
        # The first rule that matches all three decides; later rules are never read.
        if src_ok and dst_ok and port_ok:
            # Return the whole rule (its action and its name are needed).
            return r
    # No rule matched (cannot happen while the default deny R99 is the last rule).
    return None


# paths() lists every connection that the rules ALLOW (the Admin zone is allowed by design).
def paths(rules, services):
    # The result: one dictionary per allowed connection.
    out = []
    # For each service that carries findings or that the business uses...
    for svc in services:
        # ...try each source zone except Admin (R11 lets IT reach everything on purpose).
        for src in ZONES:
            # Skip the Admin zone.
            if src == "Admin":
                # continue goes to the next zone.
                continue
            # Find the rule that decides this connection.
            r = first_match(rules, src, svc)
            # Keep the connection only if that rule allows it.
            if r and r["action"] == "allow":
                # A path is EXTRA when the source zone is not one of the zones that need the service.
                extra = src not in svc["needed_by"].split()
                # Store the path with the rule that opens it.
                out.append(dict(src=src, svc=svc, rule=r["rule"], extra=extra))
    # Return all the allowed paths.
    return out


# measure() computes the three numbers that the lesson follows after each change.
def measure(p):
    # Services reachable from the Internet (one count per service, not per path).
    published = {(x["svc"]["host"], x["svc"]["port"]) for x in p if x["src"] == "Internet"}
    # Paths that the rules allow but that no business need explains.
    extra = [x for x in p if x["extra"]]
    # Service ports that the warehouse computers can reach.
    warehouse = {(x["svc"]["host"], x["svc"]["port"]) for x in p if x["src"] == "Warehouse"}
    # Return the three measures.
    return len(published), len(extra), len(warehouse)


# context() lists the findings that receive +1 likelihood (rule of Class 5): an extra path from a
# less-trusted INTERNAL zone to a service that is not already published to the Internet.
def context(p):
    # Services published to the Internet already have the highest exposure; they get no extra point.
    internet = {(x["svc"]["host"], x["svc"]["port"]) for x in p if x["src"] == "Internet"}
    # The set of findings that receive the extra point.
    found = set()
    # Examine each extra path.
    for x in [y for y in p if y["extra"] and y["src"] != "Internet"]:
        # The service of the path.
        s = x["svc"]
        # Apply the rule: less-trusted source, service not published, service with findings.
        if TRUST[x["src"]] < TRUST[s["zone"]] and (s["host"], s["port"]) not in internet and s["findings"] != "-":
            # Add every finding of the service.
            found.update(s["findings"].split())
    # Return the findings in a fixed order (sorted) for a stable output.
    return sorted(found)


# exposure_rows() builds the rows of c05_exposure_after.csv (same columns as Example 3 of Class 5).
def exposure_rows(p, services, ctx):
    # One row per service.
    rows = []
    # Loop over the services in the order of the services file.
    for s in services:
        # The paths of this service.
        mine = [x for x in p if x["svc"] is s]
        # "Office(R7) Warehouse(R9)": the zones that reach the service and the rule of each path.
        reach = " ".join(f"{x['src']}({x['rule']})" for x in mine) or "Admin only"
        # The same, for the extra paths only.
        extra = " ".join(f"{x['src']}({x['rule']})" for x in mine if x["extra"]) or "none"
        # +1 when at least one finding of the service is in the context list.
        plus = "+1" if any(f in ctx for f in s["findings"].split()) else "none"
        # Add the row.
        rows.append({"service": f"{s['host']}:{s['port']}", "zone": s["zone"], "reached_from": reach,
                     # The zones that need the service, the extra paths, the findings and the context.
                     "needed_by": s["needed_by"], "extra_paths": extra, "findings": s["findings"], "context": plus})
    # Return all the rows.
    return rows


# write_csv() saves a list of dictionaries as a CSV file.
def write_csv(path, rows):
    # Open the file for writing (newline="" avoids blank lines on Windows).
    with open(path, "w", newline="", encoding="utf-8") as fh:
        # The header comes from the keys of the first row.
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        # Write the header line.
        w.writeheader()
        # Write all the rows.
        w.writerows(rows)


# ---------------- main part ----------------
# Read the rules of FW-01, the services, the six approved changes and the new rules they bring.
rules = read_csv("data/c05_fw01_rules.csv")
# The services and the zones that need them (documented by the owners).
services = read_csv("data/c09_services.csv")
# The six changes, each with its finding, reason, owner and ticket.
changes = read_csv("data/c09_fw01_changes.csv")
# The rules that replace R8 and R9.
new_rules = read_csv("data/c09_fw01_new_rules.csv")
# Create the output folder and keep an untouched copy of the rules before any change.
os.makedirs("out", exist_ok=True)
# copyfile copies the bytes of the file exactly.
shutil.copyfile("data/c05_fw01_rules.csv", "out/fw01_rules_before.csv")
# Announce the inputs.
print(f"LOAD | {len(rules)} rules | {len(services)} services | {len(changes)} approved changes")

# Before any change: list every allowed path (the Admin zone is not listed).
p = paths(rules, services)
# One PATH line per allowed connection: source, destination, rule, and EXTRA or needed.
for x in p:
    # The status word tells whether a business need explains the path.
    status = "EXTRA" if x["extra"] else "needed"
    # Print the path.
    print(f"PATH | {x['src']} -> {x['svc']['host']}:{x['svc']['port']} {x['svc']['service']} | {x['rule']} | {status}")
# Measure the starting point and the findings that receive +1 likelihood.
pub, ext, wh = measure(p)
# The context list before the changes.
ctx_before = context(p)
# Keep the exposure rows of the starting point for comparison.
write_csv("out/c09_exposure_before.csv", exposure_rows(p, services, ctx_before))
# Print the starting point.
print(f"BEFORE | published to the Internet: {pub} | extra paths: {ext} | warehouse reaches: {wh} service ports | +1 context: {' '.join(ctx_before)}")
# The step file starts with step 0, the situation before the changes.
steps = [dict(step=0, change="before", finding="-", ticket="-", rules=len(rules), published=pub, extra=ext, warehouse_ports=wh)]

# Apply the changes one by one and measure after each one.
for ch in changes:
    # The position of the rule to change in the current list.
    idx = next(i for i, r in enumerate(rules) if r["rule"] == ch["rule"])
    # The rules that this step brings (empty for a removal).
    added = [dict(rule=n["rule"], **{k: n[k] for k in ("from", "to", "port", "action", "comment")}) for n in new_rules if n["step"] == ch["step"]]
    # Remember the old rule before it disappears (its port list is shown when a rule is narrowed).
    old = rules[idx]
    # Replace the old rule by the new ones at the same position (order matters: first match wins).
    rules = rules[:idx] + added + rules[idx + 1:]
    # Recalculate the paths and the three measures with the new rule set.
    p = paths(rules, services)
    # The three measures after this change.
    pub, ext, wh = measure(p)
    # A short text for the change: "remove R1", "replace R9 -> R9a, R9b, R9c" or "narrow R8: port 80|443|9100 -> 9100".
    text = f"{ch['op']} {ch['rule']}" + (" -> " + ", ".join(a["rule"] for a in added) if added else "")
    # A rule replaced by a rule with the same name is a narrowing: show the old and the new ports.
    if len(added) == 1 and added[0]["rule"] == ch["rule"]:
        # Build the narrowing text with the two port lists.
        text = f"narrow {ch['rule']}: port {old['port']} -> {added[0]['port']}"
    # Print the change and its effect.
    print(f"CHANGE | {ch['step']} | {text} | {ch['finding']} | {ch['ticket']} | published {pub} | extra {ext} | warehouse {wh}")
    # Keep the numbers for the step file.
    steps.append(dict(step=int(ch["step"]), change=text, finding=ch["finding"], ticket=ch["ticket"], rules=len(rules),
                      # The three measures after the change.
                      published=pub, extra=ext, warehouse_ports=wh))

# After all the changes: what the warehouse can still reach, and which findings keep +1.
for x in [y for y in p if y["src"] == "Warehouse"]:
    # One KEEP line per remaining warehouse path; each must be a documented need.
    print(f"KEEP | Warehouse -> {x['svc']['host']}:{x['svc']['port']} {x['svc']['service']} | {x['rule']} | {'EXTRA' if x['extra'] else 'needed'}")
# The context list after the changes (expected: empty).
ctx_after = context(p)
# Print the findings that lost their extra point.
print(f"CONTEXT | +1 before: {' '.join(ctx_before)} | +1 after: {' '.join(ctx_after) or 'none'}")

# Save the new rule set in the same format as the old one.
write_csv("out/fw01_rules_after.csv", [{k: r[k] for k in ("rule", "from", "to", "port", "action", "comment")} for r in rules])
# Save the exposure after the changes, in the format of Class 5 (deliverable of Lab 2 Part 03).
write_csv("out/c05_exposure_after.csv", exposure_rows(p, services, ctx_after))
# Save the measures of every step (they draw the graph of the lecture).
write_csv("out/c09_isolation_steps.csv", steps)
# Final line: the new number of rules and the three measures.
print(f"SAVED | out/fw01_rules_after.csv ({len(rules)} rules) | out/c05_exposure_after.csv | out/c09_isolation_steps.csv | extra paths now {ext}")

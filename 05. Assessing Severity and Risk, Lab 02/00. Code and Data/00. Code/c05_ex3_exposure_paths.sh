#!/usr/bin/env bash
# =====================================================================================
# c05_ex3_exposure_paths.sh  -  Example 3, Class 5 (Tue., Dec. 8, 2026)
# 420-D05-AB Vulnerability Management - Cyber.SoHo Educational Hub
#
# TASK
#   Read the rule export of the firewall FW-01 and the list of services that carry
#   AmberLoon's findings. For every service, find which network zones can really reach
#   it (rule by rule), compare that with the zones that need it, report the extra paths,
#   give +1 likelihood to the findings that a less-trusted internal zone can reach
#   without a business need, count the extra paths per rule, and save
#   out/c05_exposure.csv.
#
# HOW IT IS RELATED TO THE LECTURE
#   Lesson 3: exposure is a property of the paths to a service, not of the subnet where
#   the server sits. The inventory says "internal"; the firewall decides who can connect.
#
# WHERE IT IS USED LATER
#   Lab 2 Part 01 (column "context" of the risk register), Lab 2 Part 03 (firewall
#   hardening: rules R1, R3, R4, R6, R8, R9), Lab 3, Day 13 (re-test of the paths).
#
# LEGAL NOTICE
#   Educational material - Cyber.SoHo / Asen Grozdanov. (c) 2026 Cyber.SoHo. All rights
#   reserved. This script reads two local files and contacts no system. Full terms:
#   https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# Stop at the first error (-e), on an unset variable (-u) and when a command inside a pipe fails (-o pipefail).
set -euo pipefail
# The firewall rule export (one rule per line, in the order FW-01 evaluates them).
RULES="data/c05_fw01_rules.csv"
# The services that carry findings, with the zones that need each service.
SERVICES="data/c05_services.csv"
# The output file reused in Lab 2.
OUT="out/c05_exposure.csv"
# Trust level of each zone: a lower number is a less-trusted zone.
declare -A TRUST=([Internet]=0 [Warehouse]=1 [DMZ]=1 [Office]=2 [Servers]=3 [Edge]=3 [Admin]=4)
# Counter of extra paths created by each rule (an associative array: rule id -> count).
declare -A RULE_EXTRA=()

# Read the rule file into an array, one element per line, without the header (tail -n +2 starts at line 2).
mapfile -t RULE_LINES < <(tail -n +2 "$RULES")
# Print the input line: number of rules and of services, date of the analysis.
echo "INPUT | ${#RULE_LINES[@]} rules | $(($(wc -l < "$SERVICES") - 1)) services | analysis of 2026-12-08"
# Create the output folder if needed.
mkdir -p out
# Write the header line of the output file.
echo "service,zone,reached_from,needed_by,extra_paths,findings,context" > "$OUT"

# Read the services one line at a time; IFS=, splits each line on commas into the named variables.
while IFS=, read -r host zone port service findings needed inventory; do
    # Skip the header line of the services file.
    [[ "$host" == "host" ]] && continue
    # The zones that reach this service, the extra ones (reach without need), and the findings of the context rule.
    reach=""; extra=""; why=""; expo=""
    # Examine the rules in order.
    for line in "${RULE_LINES[@]}"; do
        # Split the rule into its six fields.
        IFS=, read -r rid from to rport action comment <<< "$line"
        # Only "allow" rules open a path; the default deny is the last rule.
        [[ "$action" == "allow" ]] || continue
        # The destination matches when the rule names the host, its zone, or "any".
        if [[ "$to" == "$host" || "$to" == "$zone" || "$to" == "any" ]]; then
            # The port matches when the rule says "any" or lists the port between | separators.
            if [[ "$rport" == "any" || "|$rport|" == *"|$port|"* ]]; then
                # Record the zone and the rule that opens the path.
                reach+="$from($rid) "
                # A path is extra when the zone does not need the service (the admin zone is always allowed).
                if [[ " $needed " != *" $from "* && "$from" != "Admin" ]]; then
                    # Record the extra path.
                    extra+="$from($rid) "
                    # Count one more extra path for this rule.
                    RULE_EXTRA[$rid]=$(( ${RULE_EXTRA[$rid]:-0} + 1 ))
                    # A path from the Internet to a service the inventory calls internal changes its exposure itself.
                    if [[ "$from" == "Internet" && "$inventory" != "internet" ]]; then
                        # Remember the rule that publishes the service.
                        expo="internet via $from($rid)"
                    # A less-trusted internal zone (lower trust number) reaching the service without need is a context factor.
                    elif [[ "$from" != "Internet" && "$inventory" != "internet" && ${TRUST[$from]} -lt ${TRUST[$zone]} ]]; then
                        # Collect the zone and rule as the reason for +1.
                        why+="$from($rid) "
                    fi
                fi
            fi
        fi
    done
    # Print the REACH line: service, zones that reach it, zones that need it, extra paths.
    echo "REACH | $host:$port $service | from: ${reach% } | needed by: $needed | extra: ${extra:-none}"
    # The text written in the "context" column of the output file.
    context="none"
    # Case 1: the service is published to the Internet although the inventory says internal.
    if [[ -n "$expo" ]]; then
        # Record the new exposure; the +1 rule does not add to an Internet exposure.
        context="exposure $expo"
        # One EXPOSURE line per finding of the service.
        for f in $findings; do echo "EXPOSURE | $f | inventory says internal -> $expo | exposure points 3"; done
    # Case 2: a less-trusted internal zone reaches the service without need.
    elif [[ -n "$why" && "$findings" != "-" ]]; then
        # Record the +1 and its reasons.
        context="+1 via ${why% }"
        # One CONTEXT line per finding of the service.
        for f in $findings; do echo "CONTEXT | $f | +1 likelihood | ${why% } reach $host:$port without need"; done
    fi
    # Append the line to the output file (quotes keep the spaces of the lists together).
    echo "$host:$port,$zone,\"${reach% }\",$needed,\"${extra% }\",$findings,$context" >> "$OUT"
done < "$SERVICES"

# Print one RULE line per rule that created extra paths, the largest count first (sort -t'|' -k3 -nr).
for rid in "${!RULE_EXTRA[@]}"; do
    # Find the comment of the rule (the 6th field) to show why it exists.
    why=$(grep "^$rid," "$RULES" | cut -d, -f6)
    # Print the rule, its number of extra paths and its comment.
    echo "RULE | $rid | ${RULE_EXTRA[$rid]} extra paths | $why"
done | sort -t'|' -k3 -nr

# Count the services that the Internet reaches (grep -c counts matching lines).
internet=$(grep -c 'Internet(' "$OUT" || true)
# Final line: the file and two counts for the slide.
echo "SAVED | $OUT | services reached from the Internet: $internet | rules to review: ${#RULE_EXTRA[@]}"

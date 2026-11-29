#!/usr/bin/env bash
# =====================================================================================
# Cyber.SoHo Educational Hub - 420-D05-AB Vulnerability Management - Class 2 - Example 4
# File: c02_ex4_feed_triage.sh      Language: Bash (Linux, macOS or WSL)
#
# TASK
#   Monday, November 30, 2026, 8:30 a.m. Sort the 35 items published last week by two
#   public feeds - the Canadian Centre for Cyber Security and Ubuntu security notices -
#   into "read" (the item names a product that AmberLoon uses) and "file" (it does not).
#   Then compare the vendors added to the KEV (Known Exploited Vulnerabilities) catalog
#   during the same week with AmberLoon's inventory.
#
# HOW IT RELATES TO THE LECTURE
#   Lesson 4 - "Security newsletters, feeds and the catalogs of exploited
#   vulnerabilities". Nobody reads everything: an analyst filters the feeds with the
#   company's inventory, reads what matches, and treats KEV entries first.
#
# WHERE THE RESULT IS USED LATER
#   Lab 1 Part 01 (tonight): the "feed log" - one week of triage decisions.
#   Lab 3 (Day 12, real-time monitoring and zero-day threats): the same filter runs
#   every morning, and a KEV match triggers the incident response plan.
#
# DATA
#   data/feed_week_2026-11-23_to_27.csv: real titles of the Cyber Centre "Alerts and
#   advisories" feed and of the Ubuntu security notices feed, read Nov. 29, 2026.
#   data/c02_kev_recent.txt: real KEV entries added Nov. 23-27, 2026 (catalog 2026.11.27).
#   data/c02_inventory_keywords.csv: AmberLoon's product keywords (fictional company).
#
# LEGAL NOTICE
#   Educational material - Cyber.SoHo / Asen Grozdanov. (c) 2026 Cyber.SoHo. All rights
#   reserved. For use in an isolated, authorized lab environment only, against the
#   targets this exercise designates. This script reads local text files; it contacts
#   no system. Full terms:
#   https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# Stop at the first error, refuse unset variables, and fail when a command inside a pipe fails.
set -euo pipefail
# The week's feed items: date;source;id;title (one item per line after the header).
FEED="data/feed_week_2026-11-23_to_27.csv"
# AmberLoon's inventory, reduced to keywords: keyword;assets.
INV="data/c02_inventory_keywords.csv"
# The KEV entries of the same week: dateAdded;cveID;vendor;product;dueDate;forensicTriage.
KEV="data/c02_kev_recent.txt"
# The triage log that Lab 1 Part 01 asks you to keep.
OUT="out/c02_ex4_triage_log.csv"
# Create the output folder if it does not exist.
mkdir -p out
# Extract the keywords only (first column, without the header) into a temporary list.
tail -n +2 "$INV" | cut -d';' -f1 > out/keywords.txt
# Count the feed items: all lines except the header.
total=$(tail -n +2 "$FEED" | wc -l)
# Count the items of each source with grep -c (count matching lines).
cc=$(grep -c ";Cyber Centre;" "$FEED")
# Ubuntu items are counted the same way.
ubuntu=$(grep -c ";Ubuntu;" "$FEED")
# Print the size of the week's feed.
echo "FEED | $total items | Cyber Centre $cc | Ubuntu $ubuntu"
# Print every item that matches NO keyword: grep -v inverts, -i ignores case, -F reads fixed words, -f takes them from a file.
tail -n +2 "$FEED" | grep -v -i -F -f out/keywords.txt | sed 's/^/FILED | /'
# Write the header of the triage log.
echo "date;source;id;title;decision;keyword;assets" > "$OUT"
# Counter of items to read.
toread=0
# Read the items that DO match a keyword, one at a time.
while IFS=';' read -r date source id title; do
    # grep -o prints only the part of the title that matched; head -1 keeps the first keyword found.
    kw=$(grep -o -i -F -f out/keywords.txt <<< "$title" | head -1)
    # Look up the assets of that keyword in the inventory (case-insensitive, second column).
    assets=$(grep -i "^${kw};" "$INV" | cut -d';' -f2)
    # Add one to the counter of items to read.
    toread=$((toread + 1))
    # Print the decision for the visualization and for the class.
    echo "MATCH | $date | $id | $title | keyword $kw | assets $assets"
    # Record the decision in the triage log.
    echo "$date;$source;$id;$title;READ;$kw;$assets" >> "$OUT"
# The loop reads only the matching items (grep without -v).
done < <(tail -n +2 "$FEED" | grep -i -F -f out/keywords.txt)
# The KEV part: list each vendor added during the week only once (sort -u removes duplicates).
kevhit=0
# Read the distinct vendors of the KEV entries of the week.
while read -r vendor; do
    # Count how many KEV entries this vendor received during the week.
    n=$(grep -c ";${vendor};" "$KEV")
    # Check whether the vendor name appears in AmberLoon's inventory keywords (grep -q prints nothing).
    if grep -q -i -F "$vendor" "$INV"; then
        # A KEV vendor that AmberLoon uses: this would be an emergency (7 days at AmberLoon).
        inv="YES - treat first"
        # Count the emergency.
        kevhit=$((kevhit + 1))
    # Otherwise the vendor is not in AmberLoon's inventory.
    else
        # Not used at AmberLoon: note it and move on.
        inv="no"
    # End of the decision.
    fi
    # Print the KEV line: vendor, number of new entries, and whether AmberLoon is concerned.
    echo "KEVWEEK | $vendor | new KEV entries: $n | in AmberLoon inventory: $inv"
# The loop reads the third column (vendor) of the KEV file, without the header, sorted and unique.
done < <(tail -n +2 "$KEV" | cut -d';' -f3 | sort -u)
# Final summary line of the morning triage.
echo "SUMMARY | $total items | $toread to read | $((total - toread)) filed | KEV vendors in our inventory: $kevhit | log $OUT"

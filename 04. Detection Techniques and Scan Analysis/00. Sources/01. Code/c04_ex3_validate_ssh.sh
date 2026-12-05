#!/usr/bin/env bash
# =====================================================================================
# c04_ex3_validate_ssh.sh  -  420-D05-AB Vulnerability Management - Class 4 - Example 3
# TASK: decide, for every SSH service of AmberLoon, whether CVE-2024-6387 ("regreSSHion")
#       is really present: compare the upstream version from the banner with the affected
#       range, then the installed Ubuntu package with the fixed package of USN-6859-1, and
#       label each scanner result: true positive, false positive, true negative, unconfirmed.
# LECTURE: Lesson 3 - Is the finding real? False positives, false negatives, validation.
# USED LATER: Lab 1 Part 03 (verdict column of lab1_findings_register.csv, "false positives"
#       of lab1_summary.md); Lab 2, Day 8 (patch WEB-01); Lab 3, Day 13 (re-scan to verify).
# SOURCES: Ubuntu USN-6859-1 https://ubuntu.com/security/notices/USN-6859-1 (fixed package for
#       22.04: 1:8.9p1-3ubuntu0.10); affected upstream range 8.5p1 up to, not including, 9.8p1
#       (Qualys advisory and Ubuntu CVE page https://ubuntu.com/security/CVE-2024-6387).
# LEGAL: reads a CSV file only; no connection to any host - Cyber.SoHo Legal Notice v2.0,
#        section 7.6: https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# RUN:  bash c04_ex3_validate_ssh.sh      (Kali or Ubuntu: needs dpkg for version comparison)
# =====================================================================================
# Stop on any error, on an unset variable, or on a failed command inside a pipe.
set -euo pipefail
# The evidence table: SSH banner (non-credentialed scan) and package (credentialed scan).
INPUT="c04_ssh_evidence.csv"
# The output file that feeds the verdict column of the findings register.
OUTPUT="c04_validation.csv"
# Fixed package version for Ubuntu 22.04 LTS, copied from the vendor advisory USN-6859-1.
FIXED="1:8.9p1-3ubuntu0.10"
# First upstream version that contains the flaw (the regression appeared in 8.5p1).
LOW="8.5p1"
# First upstream version that no longer contains it (OpenSSH 9.8p1 fixed it).
HIGH="9.8p1"
# Write the header line of the output file (the > operator creates or empties the file).
echo "host,ip,upstream,package,scanner_flag,verdict,outcome" > "$OUTPUT"
# Print a title so the console output can be pasted into the lab summary.
echo "CVE-2024-6387 validation - fixed package (Ubuntu 22.04): $FIXED - affected range: $LOW to before $HIGH"
# Read the evidence file line by line, skipping its header (tail -n +2 starts at line 2).
tail -n +2 "$INPUT" | while IFS=, read -r host ip banner package flag; do
    # Extract the upstream version from the banner: SSH-2.0-OpenSSH_8.9p1 Ubuntu-... -> 8.9p1
    upstream=$(sed -E 's/^SSH-2\.0-OpenSSH_([0-9.]+(p[0-9]+)?).*/\1/' <<< "$banner")
    # Rule 1: a version below 8.5p1 or at 9.8p1 and above is outside the affected range.
    if dpkg --compare-versions "$upstream" lt "$LOW" || dpkg --compare-versions "$upstream" ge "$HIGH"; then
        # The flaw is not in this code base at all, whatever the scanner said.
        verdict="not affected - version outside the affected range"
    # Rule 2: in the range, but no package information (no login possible on this device).
    elif [ -z "$package" ]; then
        # We cannot decide from the banner alone: the vendor's advisory must be checked.
        verdict="unconfirmed - no package data; check the vendor advisory"
    # Rule 3: the installed package is older than the fixed package -> the flaw is present.
    elif dpkg --compare-versions "$package" lt "$FIXED"; then
        # The host must be patched (Lab 2, Day 8).
        verdict="affected - package older than $FIXED"
    # Rule 4: the package is the fixed one or newer -> Ubuntu backported the fix.
    else
        # The upstream number still says 8.9p1, but the fix is inside the package.
        verdict="not affected - fix backported in package $package"
    fi
    # Combine the scanner's flag with the verdict to name the outcome of the scan.
    case "$flag:$verdict" in
        # Flagged and really affected: the scanner was right.
        yes:affected*) outcome="TRUE POSITIVE" ;;
        # Flagged but not affected: the scanner raised a false alarm.
        yes:not\ affected*) outcome="FALSE POSITIVE" ;;
        # Not flagged and not affected: the scanner was right to stay silent.
        no:not\ affected*) outcome="TRUE NEGATIVE" ;;
        # Not flagged but affected: the scanner missed it.
        no:affected*) outcome="FALSE NEGATIVE" ;;
        # Anything else needs more evidence before a decision.
        *) outcome="UNCONFIRMED" ;;
    esac
    # Show the decision for this host on one line.
    printf '%-7s %-12s %-6s %-20s -> %-15s %s\n' "$host" "$ip" "$upstream" "${package:-(none)}" "$outcome" "$verdict"
    # Append the same decision to the output file (>> adds a line at the end).
    echo "$host,$ip,$upstream,${package:-none},$flag,$verdict,$outcome" >> "$OUTPUT"
done
# Count each outcome in the output file (grep -c counts matching lines).
echo "Outcomes: $(grep -c 'TRUE POSITIVE' "$OUTPUT") true positive - $(grep -c 'FALSE POSITIVE' "$OUTPUT") false positive - $(grep -c 'TRUE NEGATIVE' "$OUTPUT") true negative - $(grep -c 'UNCONFIRMED' "$OUTPUT") unconfirmed"
# Confirm where the decisions were saved.
echo "Saved: $OUTPUT"

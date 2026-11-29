#!/usr/bin/env bash
# =====================================================================================
# Cyber.SoHo Educational Hub - 420-D05-AB Vulnerability Management - Class 2 - Example 3
# File: c02_ex3_vendor_fix_check.sh      Language: Bash (Ubuntu or Debian; needs dpkg)
#
# TASK
#   Compare the versions installed on two AmberLoon servers with the "fixed versions"
#   published in two vendor advisories - Ubuntu notice USN-6859-1 (OpenSSH) and the
#   Apache Log4j security page - and decide, for each pair, VULNERABLE or FIXED.
#   The script then shows why reading only the version number in a network banner
#   gives a false alarm when the vendor has "backported" the fix.
#
# HOW IT RELATES TO THE LECTURE
#   Lesson 3 - "Vendor advisories and bulletins". The CVE (Common Vulnerabilities and
#   Exposures) record tells you WHAT is wrong; the vendor advisory tells you WHICH
#   version of YOUR product contains the fix. Linux distributions such as Ubuntu keep
#   the old upstream number and add the fix in the package revision (backporting).
#
# WHERE THE RESULT IS USED LATER
#   Lab 1 Part 01: the "fixed version" and "advisory" columns of the watch list.
#   Day 4 (Lab 1, run and interpret scans): recognize scanner false positives.
#   Day 8 (Lab 2, patching): the target version of each update.
#
# DATA
#   data/c02_installed.txt: AmberLoon's software inventory (fictional company).
#   data/c02_fixed_versions.txt: fixed versions copied from USN-6859-1 (July 1, 2024)
#   and from https://logging.apache.org/log4j/2.x/security.html, read Nov. 29, 2026.
#
# LEGAL NOTICE
#   Educational material - Cyber.SoHo / Asen Grozdanov. (c) 2026 Cyber.SoHo. All rights
#   reserved. For use in an isolated, authorized lab environment only, against the
#   targets this exercise designates. This script compares text files; it contacts no
#   system. Full terms:
#   https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# Stop at the first error (-e), refuse unset variables (-u), and fail if any command of a pipe fails.
set -euo pipefail
# The inventory file: which version of which component is installed on which host.
INSTALLED="data/c02_installed.txt"
# The advisory file: for each CVE, the first version of the component that contains the fix.
FIXED="data/c02_fixed_versions.txt"
# The result file that the watch list of Lab 1 Part 01 reuses.
OUT="out/c02_ex3_fix_check.csv"
# Create the output folder if needed (-p: no error when it already exists).
mkdir -p out
# Write the header row of the CSV (comma-separated values, here with semicolons) file.
echo "host;component;installed;cve;fixed_version;advisory;status" > "$OUT"
# Counter of pairs where the fix is missing.
vulnerable=0
# Counter of pairs where the fix is already installed.
fixed_ok=0
# Outer loop: read the inventory one line at a time; IFS=';' cuts each line at the semicolons.
while IFS=';' read -r host component installed; do
    # Announce the host, the component and the installed version.
    echo "HOST | $host | $component | installed $installed"
    # Inner loop: read every advisory line that names this component.
    while IFS=';' read -r cve comp fixed advisory; do
        # dpkg compares versions with the package manager's rules: epoch, upstream version, then revision.
        if dpkg --compare-versions "$installed" lt "$fixed"; then
            # The installed version is LOWER than the fixed version: the flaw is still present.
            status="VULNERABLE"
            # Add one to the counter of vulnerable pairs.
            vulnerable=$((vulnerable + 1))
        # Otherwise the installed version is equal to or higher than the fixed version.
        else
            # The vendor's fix is already installed.
            status="FIXED"
            # Add one to the counter of fixed pairs.
            fixed_ok=$((fixed_ok + 1))
        # End of the if / else decision.
        fi
        # Print one result line; the visualization draws it as two marks on a version scale.
        echo "CHECK | $host | $component | $installed | $cve | $fixed | $advisory | $status"
        # Append the same result to the CSV file (>> adds a line at the end).
        echo "$host;$component;$installed;$cve;$fixed;$advisory;$status" >> "$OUT"
    # The inner loop reads only the advisory lines that contain ";component;" (grep selects them).
    done < <(grep ";${component};" "$FIXED")
# The outer loop reads the inventory without its header line (tail -n +2 starts at line 2).
done < <(tail -n +2 "$INSTALLED")

# The upstream OpenSSH project fixed CVE-2024-6387 in its release 9.8p1 (July 1, 2024).
upstream_fix="9.8p1"
# A tool that reads only the network banner of DB-01 sees the text "OpenSSH_8.9p1".
banner_version="8.9p1"
# Compare the banner number with the upstream fix, the way a tool without the vendor's data would.
if dpkg --compare-versions "$banner_version" lt "$upstream_fix"; then
    # The naive conclusion: 8.9p1 is older than 9.8p1, so DB-01 "looks" vulnerable.
    echo "BACKPORT | DB-01 | banner $banner_version is older than upstream $upstream_fix | naive verdict: VULNERABLE"
# End of the naive comparison.
fi
# The vendor's view: Ubuntu kept 8.9p1 and added the fix in package revision 3ubuntu0.10.
echo "BACKPORT | DB-01 | package 1:8.9p1-3ubuntu0.10 equals the fixed version of USN-6859-1 | vendor verdict: FIXED - the naive verdict is a false positive"
# Print the totals and the name of the result file.
echo "SUMMARY | checks $((vulnerable + fixed_ok)) | vulnerable $vulnerable | fixed $fixed_ok | saved $OUT"

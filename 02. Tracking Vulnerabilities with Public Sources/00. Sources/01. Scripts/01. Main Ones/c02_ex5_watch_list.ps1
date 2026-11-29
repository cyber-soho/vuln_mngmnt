# =====================================================================================
# Cyber.SoHo Educational Hub - 420-D05-AB Vulnerability Management - Class 2 - Example 5
# File: c02_ex5_watch_list.ps1      Language: PowerShell 7 (Windows, Linux or macOS)
#
# TASK
#   Build AmberLoon's vulnerability watch list for the week of December 1, 2026: eight
#   rows (one per CVE and asset) that combine the facts collected in Examples 1 to 4 -
#   CVSS (Common Vulnerability Scoring System) score, EPSS (Exploit Prediction Scoring
#   System) probability, KEV (Known Exploited Vulnerabilities) date, vendor advisory -
#   then give each open row a priority and a due date, and print the timeline of each CVE.
#
# HOW IT RELATES TO THE LECTURE
#   Lesson 5 - "Tracking: from a CVE to a decision". Public sources give facts; the
#   watch list turns them into decisions: who, what, by when. The four dates of the
#   timeline (published, fix available, exploitation seen, our date) are the ones
#   announced in Class 1 for Lab 1.
#
# WHERE THE RESULT IS USED LATER
#   Lab 1 Part 01 (tonight): the first version of your watch list (CSV file).
#   Day 4: compare the watch list with what the scanner finds on December 5.
#   Lab 2 (Days 5, 8, 9): prioritize, patch and harden in the order of this list.
#
# DATA
#   data/c02_watchlist_input.csv: scores, probabilities and dates are real (CVE records,
#   FIRST EPSS of Nov. 28-29, 2026, CISA KEV catalog 2026.11.27); the assets, versions
#   and statuses belong to AmberLoon Outfitters Inc., a fictional company.
#
# LEGAL NOTICE
#   Educational material - Cyber.SoHo / Asen Grozdanov. (c) 2026 Cyber.SoHo. All rights
#   reserved. For use in an isolated, authorized lab environment only, against the
#   targets this exercise designates. This script reads one local file and contacts no
#   system. Full terms:
#   https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# Stop the script at the first error instead of continuing with wrong data.
$ErrorActionPreference = 'Stop'
# The day the watch list is built: Tuesday, December 1, 2026 (the evening of Class 2).
$today = [datetime]'2026-12-01'
# AmberLoon's policy from Class 1: the number of days allowed for each severity (a hashtable of pairs).
$slaDays = @{ Critical = 15; High = 30; Medium = 90; Low = 180 }
# Any CVE listed in the KEV catalog gets 7 days at AmberLoon, whatever its score.
$kevDays = 7
# Import-Csv reads the file and turns each line into an object whose properties are the column names.
$rows = Import-Csv -Path 'data/c02_watchlist_input.csv'
# Print how many rows were read and the date of the list.
Write-Output "INPUT | $($rows.Count) rows | built on $($today.ToString('yyyy-MM-dd'))"
# An empty list that will receive the enriched rows.
$list = @()
# Study each row; $r is the current row.
foreach ($r in $rows) {
    # Convert the score from text to a decimal number so we can calculate with it.
    $cvss = [double]$r.cvss
    # The criticality of the asset (1 to 5) comes from the asset sheet of Class 1.
    $crit = [int]$r.criticality
    # The row is a KEV row when the column kev_added contains a date.
    $isKev = $r.kev_added -ne ''
    # Translate the score into the severity word of the policy: 9.0+ Critical, 7.0+ High, 4.0+ Medium, else Low.
    $severity = if ($cvss -ge 9.0) { 'Critical' } elseif ($cvss -ge 7.0) { 'High' } elseif ($cvss -ge 4.0) { 'Medium' } else { 'Low' }
    # Days allowed: 7 for a KEV row, otherwise the number of days of its severity.
    $days = if ($isKev) { $kevDays } else { $slaDays[$severity] }
    # Priority (formula of Class 1): score x criticality, plus 10 if Internet-facing, plus 15 if KEV.
    $priority = $cvss * $crit + $(if ($r.internet -eq 'yes') { 10 } else { 0 }) + $(if ($isKev) { 15 } else { 0 })
    # Days since publication: for how long the whole world has known about this flaw.
    $known = ($today - [datetime]$r.published).Days
    # A row "reported fixed" gets no due date: the scan of December 5 must confirm it first.
    $due = if ($r.status -like 'Reported fixed*') { 'verify 2026-12-05' } else { $today.AddDays($days).ToString('yyyy-MM-dd') }
    # Build the enriched row as one object: one property per column of the watch list.
    $item = [pscustomobject]@{ Cve = $r.cve; Asset = $r.asset; Component = $r.component; Cvss = $cvss; Severity = $severity; Epss = [double]$r.epss; Kev = $(if ($isKev) { $r.kev_added } else { 'no' }); Priority = [math]::Round($priority, 1); Days = $days; Due = $due; KnownDays = $known; Status = $r.status; Advisory = $r.advisory; Published = $r.published; FixDate = $(if ($r.fix_date) { $r.fix_date } else { 'none' }); KevDue = $(if ($r.kev_due) { $r.kev_due } else { 'n/a' }) }
    # Add the object to the list.
    $list += $item
    # Print one line per row (ToString('0.0') shows one decimal); the visualization places it on the CVSS / EPSS chart.
    Write-Output "ROW | $($item.Cve) | $($item.Asset) | CVSS $($cvss.ToString('0.0')) $severity | EPSS $($item.Epss) | KEV $($item.Kev) | priority $($item.Priority.ToString('0.0')) | due $due | known for $known days | $($item.Status)"
# End of the loop over the rows.
}

# Keep only the rows that still need an action (their status starts with "Open").
$open = @($list | Where-Object { $_.Status -like 'Open*' })
# Sort the open rows by priority, the highest first.
$ranked = $open | Sort-Object -Property Priority -Descending
# A counter for the rank numbers.
$rank = 0
# Print the ranked list of open rows.
foreach ($i in $ranked) {
    # Add one to the rank.
    $rank++
    # One line per open row: rank, CVE, asset, priority, due date and the reason for the delay.
    Write-Output "RANK | $rank | $($i.Cve) | $($i.Asset) | priority $($i.Priority.ToString('0.0')) | due $($i.Due) | $($i.Days) days ($(if ($i.Kev -ne 'no') { 'KEV' } else { $i.Severity })) | $($i.Status)"
# End of the ranking loop.
}
# Group the rows by CVE and keep the first row of each group: one timeline line per CVE.
$perCve = $list | Group-Object -Property Cve | ForEach-Object { $_.Group[0] }
# Print the four dates of each CVE: published, fix available, exploitation seen (KEV), and the U.S. federal due date.
foreach ($i in $perCve) {
    # One timeline line per CVE.
    Write-Output "TIMELINE | $($i.Cve) | published $($i.Published) | fix $($i.FixDate) | KEV $($i.Kev) | federal KEV due $($i.KevDue)"
# End of the timeline loop.
}
# Export the full list, highest priority first, to a CSV (comma-separated values) file that opens in Excel.
$list | Sort-Object -Property Priority -Descending | Export-Csv -Path 'out/c02_ex5_watch_list.csv' -NoTypeInformation -Encoding utf8
# Count the rows reported fixed (to be verified by the scan).
$fixedCount = @($list | Where-Object { $_.Status -like 'Reported fixed*' }).Count
# Count the rows for which the vendor offers no fix.
$noFix = @($list | Where-Object { $_.Status -like '*no vendor fix*' }).Count
# Print the summary line.
Write-Output "SUMMARY | $($list.Count) rows | $($open.Count) open | $fixedCount reported fixed (verify on the Dec. 5 scan) | $noFix without a vendor fix | saved out/c02_ex5_watch_list.csv"

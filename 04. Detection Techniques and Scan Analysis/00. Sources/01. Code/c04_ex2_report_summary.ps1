# =====================================================================================
# c04_ex2_report_summary.ps1  -  420-D05-AB Vulnerability Management - Class 4 - Example 2
# TASK: read the Greenbone report of task T3 (Servers) exported as "CSV Results", keep the
#       results whose Quality of Detection is 70 % or more, count them by severity band and
#       by host, list what the filter hid, and write the first rows of the findings register.
# LECTURE: Lesson 2 - Reading a vulnerability report (fields, severity, counting correctly).
# USED LATER: Lab 1 Part 03 (lab1_findings_register.csv and "findings by severity for each
#       scanner" in lab1_summary.md); Integrative Project report, Day 10 (findings tables).
# DATA: t3_servers_greenbone_2026-12-05.csv - a teaching sample built for AmberLoon; the
#       check numbers (NVT OID) of your own report will be different.
# LEGAL: a scan report is confidential - Cyber.SoHo Legal Notice v2.0, sections 7.5 and 7.6:
#        https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# RUN:  pwsh ./c04_ex2_report_summary.ps1     (PowerShell 7 on Kali, or Windows PowerShell 5.1)
# =====================================================================================
# Stop at the first error instead of continuing with half-read data.
$ErrorActionPreference = 'Stop'
# The report file exported from Greenbone: Scans > Reports > Download > CSV Results.
$report = 't3_servers_greenbone_2026-12-05.csv'
# Greenbone's default filter hides results whose Quality of Detection (QoD) is below 70 %.
$minQoD = 70
# This function turns a CVSS base score into the band of FIRST's CVSS v3.1 rating scale.
function Get-Band([double]$score) {
    # 9.0 to 10.0 is Critical.
    if ($score -ge 9.0) { return 'Critical' }
    # 7.0 to 8.9 is High.
    if ($score -ge 7.0) { return 'High' }
    # 4.0 to 6.9 is Medium.
    if ($score -ge 4.0) { return 'Medium' }
    # 0.1 to 3.9 is Low.
    if ($score -gt 0.0) { return 'Low' }
    # 0.0 is None: in Greenbone these are "Log" results (information, not a weakness).
    return 'None'
}
# Import-Csv reads the file and gives one object per line, with one property per column.
$all = Import-Csv -Path $report
# Add two computed properties to every result: its band and whether a login was used.
foreach ($r in $all) {
    # The band is computed from the score, so every report is counted with the same scale.
    $r | Add-Member -NotePropertyName Band -NotePropertyValue (Get-Band $r.CVSS)
    # QoD 97 % means a local check (package or registry): it needed the scan account's login.
    $r | Add-Member -NotePropertyName Login -NotePropertyValue $(if ([int]$r.QoD -eq 97) { 'yes' } else { 'no' })
}
# Keep the results at or above the QoD threshold: this is what the default report shows.
$shown = $all | Where-Object { [int]$_.QoD -ge $minQoD }
# Keep the results under the threshold separately: they still deserve a look (Lesson 3).
$hidden = $all | Where-Object { [int]$_.QoD -lt $minQoD }
# Print the title and the three counts that describe the file.
Write-Output "Report: $report - task $($all[0].'Task Name')"
# How many results the file holds, how many are shown, how many the filter hides.
Write-Output "Results in file: $($all.Count) - shown (QoD >= $minQoD %): $($shown.Count) - hidden: $($hidden.Count)"
# Group the shown results by band and print the count of each band in a fixed order.
$byBand = $shown | Group-Object Band -AsHashTable -AsString
# Build one text such as "Critical 0 - High 2 - ..." for the five bands.
$line = foreach ($b in 'Critical', 'High', 'Medium', 'Low', 'None') { "$b $(@($byBand[$b]).Where({ $_ }).Count)" }
# Print the band counts on one line.
Write-Output ("By severity band (FIRST CVSS v3.1 scale): " + ($line -join ' - '))
# The weaknesses are the shown results that are not Log items (band None).
$weak = $shown | Where-Object { $_.Band -ne 'None' }
# Count unique checks (unique vulnerabilities) and the hosts they affect.
Write-Output "Weaknesses: $($weak.Count) results - $(@($weak.'NVT OID' | Sort-Object -Unique).Count) unique vulnerabilities - $(@($weak.IP | Sort-Object -Unique).Count) hosts"
# Build the host-by-band table: one row per host, one column per band.
$summary = foreach ($g in ($shown | Group-Object Hostname | Sort-Object Name)) {
    # For each band, count the results of this host in that band.
    [pscustomobject]@{ Host = $g.Name.Split('.')[0].ToUpper(); IP = $g.Group[0].IP
        Critical = @($g.Group | Where-Object Band -eq 'Critical').Count; High = @($g.Group | Where-Object Band -eq 'High').Count
        Medium = @($g.Group | Where-Object Band -eq 'Medium').Count; Low = @($g.Group | Where-Object Band -eq 'Low').Count
        Log = @($g.Group | Where-Object Band -eq 'None').Count }
}
# Show the table in the console.
$summary | Format-Table -AutoSize | Out-String -Width 120 | Write-Output
# Load the list of findings expected since Class 1 (F-01 to F-12) for this task.
$expected = Import-Csv -Path 'c04_expected_findings.csv'
# The register starts empty; new findings get N-01, N-02, ... in order of score.
$register = @(); $n = 0
# Weaknesses first (highest score first), then the hidden results, which still need a verdict.
foreach ($r in @($weak | Sort-Object { [double]$_.CVSS } -Descending) + @($hidden)) {
    # The asset name is the first part of the host name, in capitals (db-01... -> DB-01).
    $asset = $r.Hostname.Split('.')[0].ToUpper()
    # Look for an expected finding on the same asset whose keyword appears in the title.
    $match = $expected | Where-Object { $_.Asset -eq $asset -and $r.'NVT Name' -match [regex]::Escape($_.Keyword) } | Select-Object -First 1
    # Use the expected ID if there is one; otherwise create the next N number.
    if ($match) { $id = $match.ID } else { $n++; $id = 'N-{0:D2}' -f $n }
    # A hidden result is not confirmed: its verdict must be decided after validation.
    $verdict = if ([int]$r.QoD -lt $minQoD) { "to validate (QoD $($r.QoD) %)" } else { 'confirmed by the report' }
    # One register row per finding, with the columns that Lab 1 Part 03 asks for.
    $register += [pscustomobject]@{ ID = $id; Asset = $asset; Title = $r.'NVT Name'; Identifier = $r.CVEs; Check = $r.'NVT OID'
        Score = "$($r.CVSS) (CVSS, Greenbone report)"; FoundBy = 'Greenbone'; WithLogin = $r.Login; Verdict = $verdict; Evidence = $report }
    # Print the finding on one line so the class can read the decision.
    Write-Output ("{0}  {1,-6} {2,4} {3,-8} {4}" -f $id, $asset, $r.CVSS, $r.Band, $r.'NVT Name')
}
# Save the host-by-band table and the draft of the findings register.
$summary | Export-Csv -Path 'c04_report_summary.csv' -NoTypeInformation -Encoding utf8
# The draft register is completed in Lab 1 Part 03 with the Nessus results and the verdicts.
$register | Export-Csv -Path 'lab1_findings_register_draft.csv' -NoTypeInformation -Encoding utf8
# Confirm the two files.
Write-Output 'Saved: c04_report_summary.csv, lab1_findings_register_draft.csv'

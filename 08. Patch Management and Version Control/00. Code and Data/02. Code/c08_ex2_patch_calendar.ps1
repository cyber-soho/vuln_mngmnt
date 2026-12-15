# ---------------------------------------------------------------------------
# 420-D05-AB Vulnerability Management - Class 8 (Tue., Dec. 15, 2026)
# Example 2 - Patch calendar builder (PowerShell 7)
#
# TASK: read the seven change requests (CR-01 to CR-07) of AmberLoon's patch
# plan, place every change in a time slot that respects the operational
# constraints (the emergency window approved for tonight, the standard
# Sunday window 02:00-04:00, the holiday change freeze of WEB-01 and DB-01,
# the backup blackout of NAS-01, the pilot-then-wave order of the
# workstations), print the calendar, compute the last and the next Patch
# Tuesday, and save out/c08_patch_calendar.csv.
#
# HOW IT RELATES TO THE LECTURE: Lesson 2 - patch management is a process
# (inventory, identify, plan, test, deploy, verify, document). This script is
# the "plan" step: a patch that ignores the maintenance window, the freeze or
# a backup job is not executed, or it breaks something.
#
# LATER USE: the CSV fills the columns "date" and "snapshot" of
# part02/change_log.csv in Lab 2 Part 02 (tonight); the emergency-change
# rule is reused in the incident response plan of Lab 3 Part 02 (Jan. 6).
#
# RUN: pwsh ./c08_ex2_patch_calendar.ps1   (PowerShell 7 on Windows, macOS or
# Linux). Fictional company and data. Use only in the authorized lab
# (Cyber.SoHo Legal Notice v2.0, sections 6.1 and 7.4):
# https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# ---------------------------------------------------------------------------

# Stop at the first error instead of continuing with wrong data.
$ErrorActionPreference = 'Stop'
# The date of the class: every "late" and "next window" calculation starts here.
$Today = [datetime]'2026-12-15'
# Start of the emergency change window approved by the owners for tonight (overdue and frozen rows).
$EmergencyStart = [datetime]'2026-12-15 20:00'
# End of the emergency window: nothing may start or run after 22:00.
$EmergencyEnd = [datetime]'2026-12-15 22:00'
# First day of the holiday change freeze for WEB-01 and DB-01.
$FreezeStart = [datetime]'2026-12-19'
# Last day of the freeze (the whole day is frozen, so the freeze ends at 23:59).
$FreezeEnd = [datetime]'2027-01-04 23:59'
# Minutes kept free between two changes (time to check the result before the next one).
$GapMinutes = 5
# Minutes the pilot computer is observed before the second wave starts.
$PilotObservation = 30
# The input file: one line per change request.
$InputFile = Join-Path 'data' 'c08_patch_requests.csv'
# The output file: the calendar used by Lab 2 Part 02.
$OutputFile = Join-Path 'out' 'c08_patch_calendar.csv'

# Get-PatchTuesday returns the second Tuesday of a month, the day Microsoft publishes its monthly security updates.
function Get-PatchTuesday([int]$Year, [int]$Month) {
    # Start from the first day of the month.
    $day = [datetime]::new($Year, $Month, 1)
    # Move forward one day at a time until the first Tuesday is reached.
    while ($day.DayOfWeek -ne [DayOfWeek]::Tuesday) { $day = $day.AddDays(1) }
    # The second Tuesday is exactly seven days after the first one.
    return $day.AddDays(7)
}

# Get-NextSundayWindow returns the start of the first standard window (Sunday 02:00) after a given date.
function Get-NextSundayWindow([datetime]$After) {
    # Start from the next calendar day at 02:00, because tonight's window is not a Sunday window.
    $day = $After.Date.AddDays(1).AddHours(2)
    # Move forward one day at a time until the day is a Sunday.
    while ($day.DayOfWeek -ne [DayOfWeek]::Sunday) { $day = $day.AddDays(1) }
    # Return the Sunday at 02:00.
    return $day
}

# Test-Overlap tells whether two time intervals share at least one minute.
function Test-Overlap([datetime]$AStart, [datetime]$AEnd, [datetime]$BStart, [datetime]$BEnd) {
    # Two intervals overlap when each one starts before the other one ends.
    return ($AStart -lt $BEnd) -and ($BStart -lt $AEnd)
}

# Print the title of the run with the date.
Write-Output ("AmberLoon - patch calendar built on {0:ddd yyyy-MM-dd}" -f $Today)
# Import-Csv turns every line of the file into an object whose properties are the column names.
$requests = Import-Csv -Path $InputFile
# Show how many change requests were read, so that a missing line is noticed.
Write-Output ("Loaded {0} change requests from {1}" -f $requests.Count, $InputFile)
# Each performer (IT administrator, IT technician) has a cursor: the next free minute in tonight's window.
$cursor = @{}
# The end of the pilot change is remembered so that the second wave can wait for it.
$pilotEnd = $null
# $calendar collects one result object per change request.
$calendar = @()
# Handle the requests in the order of the file (the plan already sorted them by priority).
foreach ($r in $requests) {
    # Convert the due date text into a real date.
    $due = [datetime]$r.due
    # A request is late when its due date is already in the past.
    $late = $due -lt $Today
    # A frozen host whose due date falls on or after the freeze start cannot wait for a Sunday window.
    $blockedByFreeze = ($r.frozen -eq 'yes') -and ($due -ge $FreezeStart)
    # Late or freeze-blocked changes go into tonight's emergency window.
    if ($late -or $blockedByFreeze) {
        # A performer who has not worked yet tonight starts at the beginning of the window.
        if (-not $cursor.ContainsKey($r.performer)) { $cursor[$r.performer] = $EmergencyStart }
        # The change type is "Emergency": approved by the owner outside the standard window.
        $type = 'Emergency'
        # The second wave waits until the pilot has run and has been observed for 30 minutes.
        if ($r.wave -eq 'wave2' -and $pilotEnd) {
            # Start at the later of the performer's cursor and the end of the observation period.
            $start = @($cursor[$r.performer], $pilotEnd.AddMinutes($PilotObservation)) | Sort-Object | Select-Object -Last 1
        # Otherwise (the pilot or a server change), no waiting is needed:
        } else {
            # Other changes start at the performer's cursor (two people can work in parallel on different hosts).
            $start = $cursor[$r.performer]
        }
        # The end time is the start plus the planned duration of the change.
        $end = $start.AddMinutes([int]$r.minutes)
        # Move the performer's cursor after this change and its checking gap.
        $cursor[$r.performer] = $end.AddMinutes($GapMinutes)
        # Remember the end of the pilot for the second wave.
        if ($r.wave -eq 'pilot') { $pilotEnd = $end }
        # A change that would run past 22:00 does not fit and must be reported.
        $fits = $end -le $EmergencyEnd
        # The reason column explains why tonight was chosen.
        $why = if ($late) { "late since {0:MMM d} ({1})" -f $due, $r.exception } else { 'frozen from Dec. 19, due inside the freeze' }
    # Otherwise the change is neither late nor blocked by the freeze, so it waits for a standard window:
    } else {
        # Other changes use the next standard Sunday window.
        $start = Get-NextSundayWindow -After $Today
        # A frozen host skips every Sunday that falls inside the freeze.
        while ($r.frozen -eq 'yes' -and $start -ge $FreezeStart -and $start -le $FreezeEnd) { $start = $start.AddDays(7) }
        # The standard window ends two hours after it starts (04:00).
        $windowEnd = $start.AddHours(2)
        # The change type is "Normal" (planned, approved by the change advisory board).
        $type = 'Normal'
        # The default reason: the first Sunday window that respects the constraints.
        $why = 'first standard Sunday window'
        # A blackout (time when the host must not be touched) is written as "HH:mm-HH:mm".
        if ($r.blackout) {
            # Split the blackout text into its start and end times.
            $b = $r.blackout -split '-'
            # Build the blackout interval on the same day as the window.
            $bStart = $start.Date.Add([timespan]$b[0])
            # The blackout end on the same day.
            $bEnd = $start.Date.Add([timespan]$b[1])
            # If the window and the blackout overlap, the change moves to the end of the blackout.
            if (Test-Overlap $start $windowEnd $bStart $bEnd) {
                # The new start is the end of the blackout (04:00 for the backup jobs of NAS-01).
                $start = $bEnd
                # This is outside the standard window: a special window needs the board's approval.
                $type = 'Normal (special window)'
                # Explain the move in the reason column.
                $why = "backup blackout {0} overlaps the Sunday window" -f $r.blackout
            }
        }
        # The end time is the start plus the planned duration.
        $end = $start.AddMinutes([int]$r.minutes)
        # Sunday windows are not limited by tonight's 22:00 limit.
        $fits = $true
    }
    # The status says whether the change will be finished by its due date.
    $status = if ($end -le $due.AddDays(1)) { 'on time' } elseif ($r.exception) { "late, covered by $($r.exception)" } else { 'LATE - exception needed' }
    # One calendar line per request: identifier, finding, host, type, time slot, reboot and status.
    Write-Output ("{0}  {1}  {2,-11} {3,-23} {4:ddd yyyy-MM-dd HH:mm}-{5:HH:mm}  reboot:{6,-3}  {7}" -f $r.cr, $r.finding, $r.host, $type, $start, $end, $r.reboot, $status)
    # A second, indented line gives the reason for the slot and the backout plan.
    Write-Output ("        by: {0} | why: {1} | backout: {2}{3}" -f $r.performer, $why, $r.backout, $(if (-not $fits) { ' | DOES NOT FIT before 22:00' } else { '' }))
    # Keep the result as an ordered object so that the CSV columns stay in this order.
    $calendar += [pscustomobject][ordered]@{
        # Change request number.
        cr = $r.cr
        # Finding of the register.
        finding = $r.finding
        # Host or group of hosts.
        host = $r.host
        # Person who performs the change.
        performer = $r.performer
        # What is changed.
        change = $r.change
        # Emergency, Normal or Normal (special window).
        type = $type
        # Start of the slot, in an unambiguous format.
        start = $start.ToString('yyyy-MM-dd HH:mm')
        # End of the slot.
        end = $end.ToString('yyyy-MM-dd HH:mm')
        # Whether a restart is needed for the fix to be active.
        reboot = $r.reboot
        # How to undo the change if it breaks something.
        backout = $r.backout
        # The due date from the policy.
        due = $r.due
        # On time, late with exception, or late without exception.
        status = $status
        # Why this slot was chosen.
        why = $why
    }
}
# Count the emergency changes (the owners must sign each one).
$emergency = @($calendar | Where-Object { $_.type -eq 'Emergency' }).Count
# List the hosts that need a restart, because a fix is not active until the restart.
$reboots = ($calendar | Where-Object { $_.reboot -eq 'yes' } | ForEach-Object { $_.host }) -join ', '
# Count the changes that do not fit in tonight's window (they must be split or moved).
$overflow = @($calendar | Where-Object { $_.type -eq 'Emergency' -and [datetime]$_.end -gt $EmergencyEnd }).Count
# Print the summary of the plan.
Write-Output ("Summary: {0} changes, {1} emergency, {2} planned, {3} past 22:00; restarts needed on {4}" -f $calendar.Count, $emergency, ($calendar.Count - $emergency), $overflow, $reboots)
# Compute the Patch Tuesday of this month (December 2026).
$lastPT = Get-PatchTuesday -Year 2026 -Month 12
# Compute the Patch Tuesday of next month (January 2027).
$nextPT = Get-PatchTuesday -Year 2027 -Month 1
# Print both dates: the next monthly cycle starts after the freeze.
Write-Output ("Patch Tuesday: last {0:ddd yyyy-MM-dd}, next {1:ddd yyyy-MM-dd} (next monthly cycle)" -f $lastPT, $nextPT)
# Create the output folder if it does not exist.
New-Item -ItemType Directory -Force -Path (Split-Path $OutputFile) | Out-Null
# Save the calendar; -NoTypeInformation keeps the file a plain CSV that Excel and Calc open directly.
$calendar | Export-Csv -Path $OutputFile -NoTypeInformation -Encoding utf8
# Confirm where the file was written.
Write-Output ("Saved {0} lines to {1}" -f $calendar.Count, $OutputFile)

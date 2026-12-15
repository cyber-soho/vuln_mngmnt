#!/usr/bin/env bash
# =====================================================================================
# c10_ex3_metrics.sh  -  Class 10, Example 3 (Bash, GNU coreutils and awk)
# 420-D05-AB Vulnerability Management - Cyber.SoHo Educational Hub
#
# TASK
#   Turn AmberLoon's register (data/c10_register_dec18.csv) into the numbers of the
#   "Results summary" of report v0.1: findings by status, MTTR (mean time to remediate),
#   on-time rate against the SLA (service level agreement) due dates, KEV (Known
#   Exploited Vulnerabilities) findings closed within 7 days, risk points removed, the
#   overdue list and the open-risk trend (burndown) by date.  Results: printed on the
#   screen and saved in out/c10_metrics_dec18.csv and out/c10_burndown.csv.
#
# HOW IT RELATES TO THE LECTURE
#   Lesson 3 - "Metrics that mean something". Every metric has a definition, a unit,
#   a data source and a date; late items are shown, not hidden.
#
# WHERE THE RESULT IS USED LATER
#   Integrative Project Part 1 (today): section 4 "Results summary" of report v0.1.
#   Lab 3 Part 01 (Tue. Jan. 5): the KEV rule (7 days) becomes an alert threshold.
#   Lab 3 Part 03 (Tue. Jan. 12): run it again on the updated register to measure the
#   effectiveness of the corrective measures (before / after).
#
# HOW TO RUN
#   From the folder that contains data/ :   bash code/c10_ex3_metrics.sh
#   Needs GNU date (Linux, Kali, WSL); the text fields of the register contain no commas.
#
# DATA
#   AmberLoon Outfitters Inc. is a fictional company. Every value is synthetic.
#
# LEGAL NOTICE
#   Educational material - Cyber.SoHo / Asen Grozdanov. (c) 2026 Cyber.SoHo. All rights
#   reserved. For use in an isolated, authorized lab environment only, against the targets
#   this exercise designates. This script reads a local file; it contacts no system.
#   Full terms: https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# Stop at the first error, on any unset variable, and when a command inside a pipe fails.
set -euo pipefail

# The data cut-off of the report (ISO 8601 date: year-month-day).
CUTOFF="2026-12-18"
# The register: the single source of truth of every number below.
REGISTER="data/c10_register_dec18.csv"
# The folder that receives the two CSV files.
OUTDIR="out"
# Create the output folder; -p means "no error if it already exists".
mkdir -p "$OUTDIR"

# Define a function that prints the number of days from date $1 to date $2.
days_between() {
  # Convert both dates to seconds since 1970 (UTC avoids daylight-saving shifts), subtract, divide by 86400 s.
  echo $(( ( $(date -u -d "$2" +%s) - $(date -u -d "$1" +%s) ) / 86400 ))
# End of the function.
}

# Number of lines read from the register (all entries).
total=0
# Number of confirmed findings (false positives and unconfirmed entries are excluded).
confirmed=0
# Number of findings closed and verified.
closed=0
# Sum of the days from detection to verified closure (used for the MTTR).
days_sum=0
# Number of closed findings verified on or before their due date.
on_time=0
# Number of confirmed findings listed in CISA's KEV catalog.
kev_total=0
# Number of KEV findings verified within 7 days of their detection (AmberLoon's KEV rule).
kev_in_time=0
# Risk points of all confirmed findings (risk = likelihood x impact, Class 5).
risk_total=0
# Risk points of the findings that are closed and verified.
risk_closed=0
# Associative array: number of confirmed findings in each status.
declare -A count
# List of the open findings that are past their due date at the cut-off.
overdue=()
# List of "date:risk" pairs: when each confirmed finding entered the register.
detections=()
# List of "date:risk" pairs: when each finding was closed and verified.
closures=()

# Print the title line with the cut-off date.
echo "AmberLoon - metrics of report v0.1 - data cut-off $CUTOFF"
# Read the register line by line; IFS=, splits on commas; tail skips the header line.
while IFS=, read -r id asset title identifier cvss cvss_version severity kev risk risk_band priority detected due owner status fixed verified record evidence decision; do
  # Count every entry of the register.
  total=$((total + 1))
  # False positives and unconfirmed entries are not vulnerabilities: they are not counted.
  if [[ "$status" == "False positive" || "$status" == "Unconfirmed" ]]; then
    # Go straight to the next line.
    continue
  # End of the test.
  fi
  # Count the confirmed finding.
  confirmed=$((confirmed + 1))
  # Add 1 to the counter of its status (0 when the status is seen for the first time).
  count["$status"]=$(( ${count["$status"]:-0} + 1 ))
  # Add its risk points to the total.
  risk_total=$((risk_total + risk))
  # Remember its detection date and risk for the burndown.
  detections+=("$detected:$risk")
  # KEV findings are counted separately.
  if [[ "$kev" == "yes" ]]; then
    # One more KEV finding.
    kev_total=$((kev_total + 1))
  # End of the test.
  fi
  # Only closed-and-verified findings feed the time metrics.
  if [[ "$status" == "Closed - verified" ]]; then
    # Days from detection to verified closure (the remediation time of this finding).
    d=$(days_between "$detected" "$verified")
    # One more closed finding.
    closed=$((closed + 1))
    # Add its days to the sum used for the mean.
    days_sum=$((days_sum + d))
    # Its risk points are removed from the open risk.
    risk_closed=$((risk_closed + risk))
    # Remember its closure date and risk for the burndown.
    closures+=("$verified:$risk")
    # ISO dates compare correctly as text: verified on or before due means "on time".
    if [[ ! "$verified" > "$due" ]]; then
      # One more closure on time.
      on_time=$((on_time + 1))
      # No lateness to print.
      note="on time"
    # Otherwise the closure was late.
    else
      # Print how many days late.
      note="LATE by $(days_between "$due" "$verified") day(s)"
    # End of the test.
    fi
    # A KEV finding closed in 7 days or less respects AmberLoon's KEV rule.
    if [[ "$kev" == "yes" && $d -le 7 ]]; then
      # One more KEV finding closed in time.
      kev_in_time=$((kev_in_time + 1))
    # End of the test.
    fi
    # Print one line per closed finding: identifier, dates, days, on time or late.
    printf '  closed %-5s detected %s verified %s  %2d days  (%s)\n' "$id" "$detected" "$verified" "$d" "$note"
  # The finding is not closed: check whether it is past its due date.
  elif [[ -n "$due" && "$due" < "$CUTOFF" ]]; then
    # Add it to the overdue list with its status, lateness and record.
    overdue+=("$id - $status - $(days_between "$due" "$CUTOFF") day(s) late - record: ${record:-none}")
  # End of the test.
  fi
# The input of the loop is the register without its first line (the header).
done < <(tail -n +2 "$REGISTER")

# MTTR = sum of remediation days divided by the number of closed findings (awk prints one decimal).
mttr=$(awk -v s="$days_sum" -v n="$closed" 'BEGIN { printf "%.1f", s / n }')
# On-time rate in percent, one decimal.
on_time_pct=$(awk -v a="$on_time" -v n="$closed" 'BEGIN { printf "%.1f", 100 * a / n }')
# Share of the risk points removed, in percent, no decimal.
risk_pct=$(awk -v a="$risk_closed" -v n="$risk_total" 'BEGIN { printf "%.0f", 100 * a / n }')
# Open risk points still carried by the company.
risk_open=$((risk_total - risk_closed))

# Print a separator line.
echo "-------------------------------------------------------------"
# Print the number of entries and of confirmed findings.
echo "Entries: $total | confirmed findings: $confirmed"
# Print the count of each status, in the order of the agreed vocabulary.
for s in "Open" "Scheduled" "Mitigated" "Fixed - not verified" "Closed - verified" "Exception" "Risk accepted"; do
  # Print the status and its count (0 when absent).
  printf '  %-22s %2d\n' "$s" "${count[$s]:-0}"
# End of the loop.
done
# KPI 1: the mean time to remediate.
echo "KPI 1  MTTR (detection -> verified closure): $mttr days over $closed closed findings"
# KPI 2: the on-time rate against the due dates of the policy.
echo "KPI 2  Closed on time: $on_time of $closed ($on_time_pct %)"
# KPI 3: the KEV rule (7 days).
echo "KPI 3  KEV findings closed within 7 days: $kev_in_time of $kev_total"
# KPI 4: the risk removed.
echo "KPI 4  Risk points removed: $risk_closed of $risk_total ($risk_pct %) - open risk: $risk_open"
# KPI 5: the overdue open items.
echo "KPI 5  Open items past their due date: ${#overdue[@]}"
# Print each overdue item on its own line.
for o in "${overdue[@]}"; do
  # Indent the line under KPI 5.
  echo "       $o"
# End of the loop.
done

# Write the metrics file: one metric per line with its definition, so the reader can check it.
{
  # Header line of the CSV file.
  echo "metric,value,definition"
  # Confirmed findings.
  echo "confirmed_findings,$confirmed,entries minus false positives and unconfirmed (cut-off $CUTOFF)"
  # Closed and verified findings.
  echo "closed_verified,$closed,status Closed - verified"
  # MTTR.
  echo "mttr_days,$mttr,mean days from detection to verified closure (closed findings only)"
  # On-time rate.
  echo "closed_on_time_pct,$on_time_pct,closed on or before the due date / closed"
  # KEV rule.
  echo "kev_closed_within_7_days,$kev_in_time of $kev_total,KEV findings verified within 7 days of detection"
  # Risk removed.
  echo "risk_removed_pct,$risk_pct,risk points of closed findings / risk points of all confirmed findings"
  # Open risk.
  echo "open_risk_points,$risk_open,risk points not yet removed (mitigated - scheduled - accepted included)"
  # Overdue items.
  echo "overdue_open_items,${#overdue[@]},not closed and due date before the cut-off"
# Send everything printed in the braces to the metrics file.
} > "$OUTDIR/c10_metrics_dec18.csv"

# Print the title of the burndown table.
echo "Burndown (open risk points / open findings by date):"
# Write the header of the burndown file.
echo "date,open_risk,open_findings" > "$OUTDIR/c10_burndown.csv"
# Compute the open risk at each reporting date of the project.
for day in 2026-12-01 2026-12-05 2026-12-08 2026-12-12 2026-12-15 2026-12-16 "$CUTOFF"; do
  # Start the counters of this date at zero.
  open_r=0
  # Number of open findings at this date.
  open_n=0
  # Add every finding already detected at this date.
  for p in "${detections[@]}"; do
    # The part before ":" is the date; ISO dates compare as text.
    if [[ ! "${p%%:*}" > "$day" ]]; then
      # The part after ":" is the risk.
      open_r=$((open_r + ${p##*:}))
      # One more open finding.
      open_n=$((open_n + 1))
    # End of the test.
    fi
  # End of the loop over detections.
  done
  # Remove every finding already closed and verified at this date.
  for p in "${closures[@]}"; do
    # Closure on or before this date.
    if [[ ! "${p%%:*}" > "$day" ]]; then
      # Its risk is no longer open.
      open_r=$((open_r - ${p##*:}))
      # One less open finding.
      open_n=$((open_n - 1))
    # End of the test.
    fi
  # End of the loop over closures.
  done
  # Print the line of this date.
  printf '  %s  %3d points  %2d findings\n' "$day" "$open_r" "$open_n"
  # Add the same line to the burndown file.
  echo "$day,$open_r,$open_n" >> "$OUTDIR/c10_burndown.csv"
# End of the loop over the dates.
done
# Print where the files are.
echo "Saved: $OUTDIR/c10_metrics_dec18.csv and $OUTDIR/c10_burndown.csv"

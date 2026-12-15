#!/usr/bin/env bash
# =====================================================================================
# c09_ex1_baseline_audit.sh  -  Example 1, Class 9 (Wed., Dec. 16, 2026)
# 420-D05-AB Vulnerability Management - Cyber.SoHo Educational Hub
#
# TASK     Audit DB-01 (Ubuntu 22.04 LTS) against the 14 checks of the AmberLoon Linux
#          server baseline v1, before and after tonight's hardening, and compute a
#          conformity score. Approved exceptions (data/c09_exceptions.csv) are applied.
# LESSON   Lesson 1 - hardening configurations: baseline, default values, drift, exception.
# LATER    out/c09_baseline_DB-01_before.csv and _after.csv -> Lab 2 Part 03 (proof of N-03,
#          DB-01 line of hardening_evidence.md); Lab 3 Part 01 (Wazuh SCA policies) and
#          Lab 3 Part 03 (conformity validated again, EZ05 4.3).
# RUN      bash c09_ex1_baseline_audit.sh          (both snapshots)
#          bash c09_ex1_baseline_audit.sh after    (one snapshot)
# LEGAL    Read-only extracts of a designated lab server only. Never audit or change a
#          system you are not authorized to touch. Cyber.SoHo Legal Notice, sections 6-7:
#          https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# =====================================================================================

# Stop at the first error (-e), on an unset variable (-u) and when a command inside a pipe fails (-o pipefail).
set -euo pipefail

# Move to the folder of the script, so that data/ and out/ are found wherever the script is started from.
cd "$(dirname "$0")"

# The baseline: one line per check (id, area, setting, file, key, operator, expected value, default value, ...).
BASELINE="data/c09_linux_baseline.csv"
# The approved exceptions: one line per deviation that the owner accepted, with its dates.
EXCEPTIONS="data/c09_exceptions.csv"
# The host that the extracts come from; it is written in every output line.
HOST="DB-01"
# Which snapshots to audit: the first argument of the command line, or both when there is none.
WHICH="${1:-both}"
# Create the output folder if it does not exist yet (-p: no error when it exists).
mkdir -p out

# ---------- functions that read ONE value from ONE configuration extract ----------

# sshd_config: OpenSSH uses the FIRST value it finds for a keyword; lines that start with # are comments.
sshd_value() {
    # awk compares the first word of each line with the keyword (lower case on both sides) and prints the second word.
    awk -v k="$2" 'tolower($1)==tolower(k) {print $2; exit}' "$1"
# End of the function sshd_value.
}

# sysctl.conf: lines are "key = value"; when a key appears twice, the LAST line wins.
sysctl_value() {
    # -F'=' splits on the equal sign; gsub removes the spaces around the key and the value.
    awk -F'=' -v k="$2" '{gsub(/[ \t]/,"",$1); gsub(/^[ \t]+|[ \t]+$/,"",$2)} $1==k {v=$2} END {print v}' "$1"
# End of the function sysctl_value.
}

# mysqld.cnf: same "key = value" form, but only inside the [mysqld] section.
mysql_value() {
    # sec remembers the current [section]; only lines of [mysqld] are compared with the key.
    awk -F'=' -v k="$2" '/^\[/{sec=$0; next} {gsub(/[ \t]/,"",$1); gsub(/^[ \t]+|[ \t]+$/,"",$2)} sec=="[mysqld]" && $1==k {v=$2} END {print v}' "$1"
# End of the function mysql_value.
}

# stat_shadow.txt holds the output of: stat -c '%a %n' /etc/shadow  ->  "640 /etc/shadow".
mode_value() {
    # The permission is the first word of the line that names the file.
    awk -v f="$2" '$2==f {print $1}' "$1"
# End of the function mode_value.
}

# enabled_services.txt holds the output of: systemctl list-unit-files --state=enabled.
service_value() {
    # A unit listed as "enabled" is enabled; a unit that is absent from the list is disabled.
    if awk -v u="$2" '$1==u && $2=="enabled" {found=1} END {exit !found}' "$1"; then echo enabled; else echo disabled; fi
# End of the function service_value.
}

# 20auto-upgrades lines look like: APT::Periodic::Unattended-Upgrade "1";
apt_value() {
    # -F'"' splits on the double quotes, so the value between them is field 2.
    awk -F'"' -v k="$2" 'index($1,k)==1 {print $2}' "$1"
# End of the function apt_value.
}

# mode_ok ACTUAL MAX: true when ACTUAL gives no permission that MAX does not give (digit by digit, in octal).
mode_ok() {
    # Compare owner, group and others separately: a bit set in ACTUAL but not in MAX means "too open".
    local a="$1" m="$2" i
    # Loop over the three digits (positions 0, 1 and 2).
    for i in 0 1 2; do
        # The arithmetic test (( )) uses bitwise AND (&) and NOT (~) on the two digits.
        (( (${a:i:1} & ~${m:i:1}) == 0 )) || return 1
    # End of the loop over the three digits.
    done
    # All three digits are within the limit.
    return 0
# End of the function mode_ok.
}

# exception_for CHECK DATE: prints the exception id when an approved exception covers the check on that date.
exception_for() {
    # Dates are written YYYY-MM-DD, so a string comparison gives the right order.
    awk -F',' -v h="$HOST" -v c="$1" -v d="$2" 'NR>1 && $2==h && $3==c && $7<=d && d<=$8 {print $1; exit}' "$EXCEPTIONS"
# End of the function exception_for.
}

# ---------- the audit of one snapshot ----------
audit() {
    # $1 is "before" or "after"; the folder of extracts is data/DB-01_before or data/DB-01_after.
    local label="$1" dir="data/${HOST}_$1"
    # The audit date is written in SNAPSHOT.txt by the person who took the extracts.
    local adate; adate=$(awk -F': ' '$1=="audit_date" {print $2}' "$dir/SNAPSHOT.txt")
    # The CSV file of this audit, and its header line.
    local out="out/c09_baseline_${HOST}_${label}.csv"
    # Write the header line of the CSV file (">" creates the file or empties it).
    echo "id,area,setting,expected,found,source,result,exception" > "$out"
    # Counters for the score, and two associative arrays for the score per area.
    local pass=0 fail=0 exc=0; declare -A A_TOT=() A_OK=()
    # Announce the snapshot: which host, which date, how many checks.
    echo "AUDIT | $HOST $label | snapshot of $adate | $(($(wc -l < "$BASELINE") - 1)) checks"
    # Read the baseline one line at a time; the first 8 fields are enough, the rest goes to "rest".
    while IFS=, read -r id area setting file key op expected default rest; do
        # Skip the header line of the CSV file.
        [[ "$id" == "id" ]] && continue
        # Choose the reader that matches the type of file, and read the configured value.
        case "$file" in
            # The SSH server configuration: first value wins.
            sshd_config)          found=$(sshd_value   "$dir/$file" "$key") ;;
            # The kernel settings: last value wins.
            sysctl.conf)          found=$(sysctl_value "$dir/$file" "$key") ;;
            # The MySQL settings of the [mysqld] section.
            mysqld.cnf)           found=$(mysql_value  "$dir/$file" "$key") ;;
            # The permissions of /etc/shadow.
            stat_shadow.txt)      found=$(mode_value   "$dir/$file" "$key") ;;
            # The list of enabled services.
            enabled_services.txt) found=$(service_value "$dir/$file" "$key") ;;
            # The automatic-update settings of APT (Advanced Package Tool).
            20auto-upgrades)      found=$(apt_value    "$dir/$file" "$key") ;;
        # End of the case statement.
        esac
        # When the setting is absent or commented out, the program uses its default value.
        source="file"; if [[ -z "$found" ]]; then found="$default"; source="default"; fi
        # Compare the value found with the value required, according to the operator of the check.
        case "$op" in
            # eq: the value must be exactly the required value.
            eq)   [[ "$found" == "$expected" ]] && ok=1 || ok=0 ;;
            # le: the value must be a number lower than or equal to the maximum.
            le)   [[ "$found" =~ ^[0-9]+$ ]] && (( found <= expected )) && ok=1 || ok=0 ;;
            # mode: three octal digits that give no more permission than the maximum.
            mode) [[ "$found" =~ ^[0-7]{3}$ ]] && mode_ok "$found" "$expected" && ok=1 || ok=0 ;;
            # off: the service must not be enabled.
            off)  [[ "$found" == "disabled" ]] && ok=1 || ok=0 ;;
        # End of the case statement.
        esac
        # A failed check may be covered by an approved exception that is valid on the audit date.
        ex=""; if (( ok == 0 )); then ex=$(exception_for "$id" "$adate"); fi
        # Decide the result and count it.
        if (( ok == 1 )); then result="PASS"; pass=$((pass + 1))
        # Not compliant, but covered by a valid exception: EXCEPTION.
        elif [[ -n "$ex" ]]; then result="EXCEPTION"; exc=$((exc + 1))
        # Not compliant and no exception: FAIL (fi closes the if).
        else result="FAIL"; fail=$((fail + 1)); fi
        # Count the check in its area, and count it as compliant only when it passed.
        A_TOT[$area]=$(( ${A_TOT[$area]:-0} + 1 )); (( ok == 1 )) && A_OK[$area]=$(( ${A_OK[$area]:-0} + 1 ))
        # Write the requirement in words: "<= 4" for a maximum, "640 or stricter" for a permission, the value otherwise.
        case "$op" in le) shown="<= $expected" ;; mode) shown="$expected or stricter" ;; *) shown="$expected" ;; esac
        # Prepare the words " (default)" when the value was not written in the file, so the reader knows where it comes from.
        note=""; [[ "$source" == "default" ]] && note=" (default)"
        # Print one line per check: what was required, what was found (and whether it is a default), the result.
        echo "CHECK | $id | $area | $setting | expected $shown | found $found$note | $result${ex:+ ($ex)}"
        # Append the same facts to the CSV file (the setting is quoted because it contains spaces).
        echo "$id,$area,\"$setting\",$expected,$found,$source,$result,$ex" >> "$out"
    # End of the loop; "< $BASELINE" feeds the baseline file to the while loop.
    done < "$BASELINE"
    # The total number of checks of this snapshot.
    local total=$((pass + fail + exc))
    # The score is the share of checks that pass, rounded to the nearest whole percent (integer arithmetic).
    local score=$(( (200 * pass / total + 1) / 2 ))
    # Print the score per area in the order of the baseline (used by the graph of the lecture).
    echo "AREA | $label | SSH ${A_OK[SSH]:-0}/${A_TOT[SSH]} | Kernel network ${A_OK[Kernel network]:-0}/${A_TOT[Kernel network]} | MySQL ${A_OK[MySQL]:-0}/${A_TOT[MySQL]} | Files ${A_OK[Files]:-0}/${A_TOT[Files]} | Services ${A_OK[Services]:-0}/${A_TOT[Services]} | Updates ${A_OK[Updates]:-0}/${A_TOT[Updates]}"
    # Print the total score of the snapshot.
    echo "SCORE | $HOST $label | PASS $pass | FAIL $fail | EXCEPTION $exc | $score % of $total checks"
    # Tell where the details are saved.
    echo "SAVED | $out"
# End of the function audit.
}

# ---------- main part ----------
# Audit one snapshot or both, as asked on the command line.
case "$WHICH" in
    # One snapshot only.
    before|after) audit "$WHICH" ;;
    # Both snapshots, the "before" first.
    both)         audit before; audit after ;;
    # Any other argument: show how to use the script and stop with an error code.
    *)            echo "usage: bash $0 [before|after|both]"; exit 1 ;;
# End of the case statement.
esac

# When both snapshots were audited, compare them check by check.
if [[ "$WHICH" == "both" ]]; then
    # join pairs the two CSV files on the check id (field 1), after sorting them; one joined line per check.
    pairs=$(join -t, <(tail -n +2 "out/c09_baseline_${HOST}_before.csv" | sort) <(tail -n +2 "out/c09_baseline_${HOST}_after.csv" | sort))
    # awk counts the checks that were FAIL before (field 7) and are PASS after (field 14).
    fixed=$(echo "$pairs" | awk -F',' '$7=="FAIL" && $14=="PASS" {n++} END {print n+0}')
    # Print the conclusion of the comparison: how many failures were fixed by tonight's changes.
    echo "COMPARE | $HOST | $fixed failed checks now PASS | remaining failures and exceptions are listed above"
# End of the if statement.
fi

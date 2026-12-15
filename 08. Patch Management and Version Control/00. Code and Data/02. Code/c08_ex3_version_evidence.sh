#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# 420-D05-AB Vulnerability Management - Class 8 (Tue., Dec. 15, 2026)
# Example 3 - Version evidence and rollback with Git (Bash)
#
# TASK: keep the configuration files and the package-version lists of
# WEB-01 and DB-01 under version control (Git): commit the "before" state,
# show why version numbers must never be compared as text, commit the
# "after" state of each fix, list what changed, prove every fixed version
# with dpkg --compare-versions (before = FAIL, after = PASS), detect an
# unapproved configuration change made during the window, undo it with
# git revert, and save the history to out/c08_git_log.txt.
#
# HOW IT RELATES TO THE LECTURE: Lesson 3 - version control has two meanings
# in patching: reading and comparing versions correctly (the proof that a fix
# is installed) and recording every change with Git (who, what, when, why),
# so that one change can be undone without undoing the security patch.
#
# LATER USE: Lab 2 Part 02 asks for part02/git_log.txt and
# part02/versions_before_after.md: this script produces both kinds of
# evidence. Lab 3 Part 03 (Jan. 12) compares the configuration with the
# baseline committed here.
#
# RUN (from the folder that contains data/):  bash c08_ex3_version_evidence.sh
# Needs bash, git and dpkg (Kali, Ubuntu or Debian). It works only on copies
# in out/c08_configs_demo; it changes nothing on the system. Fictional company
# and data. Authorized lab only (Cyber.SoHo Legal Notice v2.0, s. 6.1, 7.4):
# https://cyber-soho.github.io/prevmon/00.01.%20cyber.soho%20-%20legal.html
# ---------------------------------------------------------------------------

# Stop on any error (-e), on an unset variable (-u) and on a failure inside a pipe (-o pipefail).
set -euo pipefail
# The data folder holds the version lists and configuration excerpts collected in the lab.
DATA="$(pwd)/data"
# The demo repository is created inside out/ so that the script never touches real files.
REPO="$(pwd)/out/c08_configs_demo"
# The history file that Lab 2 Part 02 asks for.
LOG_FILE="$(pwd)/out/c08_git_log.txt"
# The approved value of bind-address on DB-01 (AmberLoon baseline).
BASELINE_BIND="10.50.20.21"

# commit_at TIME MESSAGE: commit with a fixed date, so that every student obtains the same history.
commit_at() {
    # GIT_AUTHOR_DATE and GIT_COMMITTER_DATE replace the clock of the computer for this one commit.
    GIT_AUTHOR_DATE="$1" GIT_COMMITTER_DATE="$1" git commit -q -m "$2"
    # Print the short identifier and the message of the commit just created.
    echo "COMMIT $(git log -1 --format='%h %s')"
}

# installed FILE PACKAGE: print the version of a package from a version list.
installed() {
    # awk prints the second column of the line whose first column is the package name.
    awk -v p="$2" '$1==p {print $2}' "$1"
}

# fixed_check FOLDER LABEL: print PASS or FAIL for every line of the fixed-versions list, for one state (before or after).
fixed_check() {
    # Read the list of fixed versions line by line, skipping the comment line.
    grep -v '^#' "$DATA/c08_fixed_versions.txt" | while read -r host pkg fixed src; do
        # The version list of the host comes from the state given as first argument (before or after).
        list="$1/$host.versions"
        # The kernel is special: what counts is the RUNNING kernel, not only the installed package.
        if [ "$pkg" = "kernel" ]; then
            # Read the running kernel (the output of uname -r recorded in the list).
            running=$(installed "$list" kernel-running)
            # The package of the running kernel is linux-image-<release>.
            have=$(installed "$list" "linux-image-$running")
        # Otherwise the line names an ordinary package:
        else
            # Any other package: read its installed version directly.
            have=$(installed "$list" "$pkg")
        # End of the choice between the kernel and an ordinary package.
        fi
        # dpkg --compare-versions applies the Debian rules (epoch, upstream version, revision).
        if dpkg --compare-versions "$have" ge "$fixed"; then verdict="PASS"; else verdict="FAIL"; fi
        # One line per check: host, package, installed version, fixed version, source and verdict.
        echo "VERIFY $2 $host $pkg $have >= $fixed ($src): $verdict"
    # End of the loop over the lines of the fixed-versions list.
    done
}

# Start from an empty demo folder: remove an old run, then create the folder.
rm -rf "$REPO" && mkdir -p "$REPO"
# Work inside the demo folder from now on.
cd "$REPO"
# Create a Git repository whose first branch is called main.
git -c init.defaultBranch=main init -q
# The name recorded in every commit of this demo (never your real name in a public repository).
git config user.name "Lab Student"
# The e-mail recorded in every commit (a lab address, not a real one).
git config user.email "student@amberloon.lab"
# One folder per host keeps the evidence of WEB-01 and DB-01 apart.
mkdir WEB-01 DB-01
# Copy the "before" files of WEB-01: its SSH server configuration and its package versions.
cp "$DATA/web01_sshd_config" WEB-01/sshd_config && cp "$DATA/web01_versions_before.txt" WEB-01.versions
# Copy the "before" files of DB-01: its MySQL configuration and its package versions.
cp "$DATA/db01_mysqld.cnf" DB-01/mysqld.cnf && cp "$DATA/db01_versions_before.txt" DB-01.versions
# Stage every new file (git add prepares the next commit).
git add -A
# Record the BEFORE state (the snapshots of the virtual machines are taken at the same moment).
commit_at "2026-12-15T19:58:00-05:00" "BEFORE: WEB-01 and DB-01 configs and versions (snapshots pre-lab2-*-20261215)"
# A tag is a permanent name on a commit: the before state can always be found again by this name.
git tag pre-patch-2026-12-15 && echo "TAG    pre-patch-2026-12-15 -> $(git rev-parse --short HEAD)"

# The trap: two version pairs where a text comparison gives the wrong answer.
for pair in "1:8.9p1-3ubuntu0.6 1:8.9p1-3ubuntu0.10" "5.15.0-91.101 5.15.0-101.111"; do
    # set -- splits the pair into $1 (installed) and $2 (fixed).
    set -- $pair
    # [[ a > b ]] compares the two texts character by character, like a dictionary.
    if [[ "$1" > "$2" ]]; then text="newer"; else text="older"; fi
    # dpkg compares the numbers inside the versions as numbers.
    if dpkg --compare-versions "$1" lt "$2"; then real="older"; else real="newer or equal"; fi
    # Show both answers: the text answer is wrong, dpkg is right.
    echo "TRAP   $1 vs fixed $2 | as text: $text | dpkg: $real"
# End of the loop over the two version pairs.
done

# The fix of F-02 has been applied on WEB-01: copy the new version list.
cp "$DATA/web01_versions_after.txt" WEB-01.versions
# Record the AFTER state of the package (the commit message names the finding, the host and the version).
git add -A && commit_at "2026-12-15T20:34:00-05:00" "F-02 WEB-01: openssh-server 1:8.9p1-3ubuntu0.18 (fixed >= 0.10, USN-6859-1)"
# The interim mitigation LoginGraceTime 0 is no longer needed: restore a normal 30-second limit.
sed -i -e '/^# Interim mitigation/d' -e 's/^LoginGraceTime 0$/LoginGraceTime 30/' WEB-01/sshd_config
# Record the configuration change as its own commit, so that it can be undone alone if needed.
git add -A && commit_at "2026-12-15T20:36:00-05:00" "F-02 WEB-01: interim LoginGraceTime 0 removed after the fix (now 30)"
# The fix of F-05 has been applied on DB-01 (full upgrade and reboot): copy the new version list.
cp "$DATA/db01_versions_after.txt" DB-01.versions
# Record the AFTER state of DB-01.
git add -A && commit_at "2026-12-15T21:07:00-05:00" "F-05 DB-01: kernel 5.15.0-208.218 running after full-upgrade and reboot"

# git diff between the tag and now lists the lines that changed; -U0 removes the context lines.
changed=$(git diff -U0 pre-patch-2026-12-15 HEAD -- DB-01.versions | grep -c '^+[a-z]')
# Report the size of the change: a full upgrade changes much more than the one package of the finding.
echo "DIFF   DB-01: $changed package lines changed by full-upgrade (the finding named only the kernel)"
# Show three of the changed lines: the running kernel, MySQL and OpenSSH.
git diff -U0 pre-patch-2026-12-15 HEAD -- DB-01.versions | grep -E '^[-+](kernel-running|mysql-server|openssh-server)' | sed 's/^/DIFF     /'

# Extract the BEFORE state from the tag into a temporary folder (git show reads a file at any commit).
mkdir -p ../c08_state_before && for h in WEB-01 DB-01; do git show "pre-patch-2026-12-15:$h.versions" > "../c08_state_before/$h.versions"; done
# Check the fixed versions on the BEFORE state: the findings must FAIL.
fixed_check ../c08_state_before before
# Check the fixed versions on the AFTER state (the current files): the findings must PASS.
fixed_check . after

# 21:12 - a colleague edits bind-address on DB-01 without a change request, to "fix" a connection error.
git config user.name "Colleague (night shift)"
# The edit opens MySQL on every network interface (0.0.0.0) instead of the server's own address.
sed -i "s/^bind-address .*/bind-address             = 0.0.0.0/" DB-01/mysqld.cnf
# The colleague commits the change (Git records who did it, even when nobody asked for it).
git add -A && commit_at "2026-12-15T21:12:00-05:00" "quick fix: MySQL connection error after reboot"
# The commits that follow are made by the student again.
git config user.name "Lab Student"
# The baseline check reads the current value of bind-address.
bind=$(awk -F= '/^bind-address/ {gsub(/ /, "", $2); print $2}' DB-01/mysqld.cnf)
# Compare the value with the approved baseline.
if [ "$bind" = "$BASELINE_BIND" ]; then echo "CHECK  DB-01 bind-address $bind: conforms"; else echo "CHECK  DB-01 bind-address $bind: DOES NOT CONFORM (baseline $BASELINE_BIND)"; fi
# git log answers "who changed it, when and why" for the last commit on the file.
git log -1 --format='WHO    %h %an, %ad: %s' --date=format:'%H:%M' -- DB-01/mysqld.cnf
# git show prints the exact line that was removed (-) and the line that was added (+).
git show --format= -U0 HEAD -- DB-01/mysqld.cnf | grep '^[-+]bind' | sed 's/^/CHANGE /'
# git revert creates a NEW commit that undoes the colleague's commit; the history keeps both.
GIT_AUTHOR_DATE="2026-12-15T21:20:00-05:00" GIT_COMMITTER_DATE="2026-12-15T21:20:00-05:00" git revert --no-edit HEAD > /dev/null
# Print the revert commit.
echo "REVERT $(git log -1 --format='%h %s')"
# Run the baseline check again on the restored file.
bind=$(awk -F= '/^bind-address/ {gsub(/ /, "", $2); print $2}' DB-01/mysqld.cnf)
# The value must be the baseline again; the kernel patch committed earlier is still in place.
if [ "$bind" = "$BASELINE_BIND" ]; then echo "CHECK  DB-01 bind-address $bind: conforms"; else echo "CHECK  DB-01 bind-address $bind: DOES NOT CONFORM"; fi
# Mark the end of tonight's work with a second tag.
git tag post-patch-2026-12-15 && echo "TAG    post-patch-2026-12-15 -> $(git rev-parse --short HEAD)"
# Save the whole history, newest first, with the tags: this is part02/git_log.txt in Lab 2.
git log --oneline --decorate > "$LOG_FILE"
# Print the saved history line by line.
sed 's/^/LOG    /' "$LOG_FILE"
# Remove the temporary BEFORE folder (the tag keeps the before state inside Git).
rm -rf ../c08_state_before
# Final line: where the evidence is.
echo "SAVED  repository out/c08_configs_demo and history out/c08_git_log.txt"

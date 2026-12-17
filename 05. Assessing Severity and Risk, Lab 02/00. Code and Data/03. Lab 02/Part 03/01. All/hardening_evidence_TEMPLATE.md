<!-- Lab 2 Part 03 (version 2.1) - one line per change, written right after the proof. Fictional lab data only. -->
# Hardening evidence - FW01, WS01, SRV01

| Date | Host | Check or finding | Change | "Before" file | Commit | Independent proof (command, position, result) | Result |
|---|---|---|---|---|---|---|---|
| <2026-12-16> | <SRV01> | <B3> | <PermitRootLogin no, MaxAuthTries 4, X11Forwarding no> | <configs/SRV01/sshd_T_before.txt> | <abc1234> | <sudo sshd -T on SRV01: permitrootlogin no> | <PASS> |

## Baseline score
| Host | Before (PASS / applicable) | After (PASS / applicable) | Exceptions |
|---|---|---|---|
| WS01 | < / > | < / > | <EX-...> |
| SRV01 | < / > | < / > | <EX-...> |

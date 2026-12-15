# hardening_evidence.md - Lab 2 Part 03 - AmberLoon (lab) - 2026-12-16

| Target | Finding | Change | Proof (command) | Observed | Verdict |
|---|---|---|---|---|---|
| T-01 FW-01 R1, R3, R4 | N-06 F-07 F-02 | Rules R1, R3, R4 removed (CHG-2026-201 to 203) | `nmap -Pn -p 22,2222,3389 203.0.113.10   (from 198.51.100.25)` | 22/tcp filtered · 2222/tcp filtered · 3389/tcp filtered | PROVEN |
| T-02 FW-01 R6, R8, R9 | F-05 N-03 F-09 F-10 | R6 removed; R8 = port 9100 only; R9 → R9a, R9b, R9c (CHG-2026-204 to 206) | `python3 c09_ex3_isolation_planner.py` | extra paths now 0 · published 1 · warehouse 4 ports | PROVEN |
| T-03 FS-01 SMB signing | N-01 | Set-SmbServerConfiguration -RequireSecuritySignature $true -Force | `Get-SmbServerConfiguration | Select RequireSecuritySignature` | RequireSecuritySignature : True | PROVEN |
| T-04 FS-01 SMBv1 | C-01 | Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force (feature removed Sunday) | `Get-SmbServerConfiguration | Select EnableSMB1Protocol` | EnableSMB1Protocol : False | PROVEN |
| T-05 DC-01 Print Spooler | C-02 | Stop-Service Spooler; Set-Service Spooler -StartupType Disabled | `Get-Service Spooler | Select Status, StartType` | Status : Stopped · StartType : Disabled | PROVEN |
| T-06 DC-01 TLS 1.0/1.1 | N-02 | SCHANNEL keys prepared; applied after the NAS-01 firmware (CR-07) | `nmap --script ssl-enum-ciphers -p 636 10.50.20.10   (Dec. 20, after 4:30 a.m.)` | not run yet: change planned Sun., Dec. 20, 4:30 a.m. | SCHEDULED |
| T-07 PRN-01 printer | F-09 C-04 C-05 C-06 | Unique admin password; Telnet and FTP off; SNMPv3 from the Admin network only | `login with the default password · nmap -p 21,23 10.50.30.50` | login refused · 21/tcp closed · 23/tcp closed | PROVEN |
| T-08 DB-01 baseline | N-03 | Baseline v1 applied; net.ipv4.tcp_timestamps = 0 | `sysctl net.ipv4.tcp_timestamps · bash c09_ex1_baseline_audit.sh after` | tcp_timestamps = 0 · PASS 13 FAIL 0 EXCEPTION 1 (93 %) | PROVEN |
| T-09 WEB-01 old Log4j | F-01 C-07 | Archived with its SHA-256, then removed from /opt/store/backup/lib | `find / -xdev -name 'log4j-core-2.14.1.jar' | wc -l · credentialed re-scan` | 0 · re-scan: no Log4j finding on WEB-01 | PROVEN |
| T-10 WH-PC-01/02 | F-10 | Isolated by R9a, R9b, R9c; attachments and web downloads blocked | `Test-NetConnection 10.50.20.15 -Port 445   (from WH-PC-01)` | TcpTestSucceeded : False · Windows 10 still unsupported | RECORDED (exception EX-F-10) |
| T-11 CLOUD-S3 bucket | F-12 | Change request sent to the owner of the cloud account | `CR-F-12 registered; owner's change window Dec. 18` | request recorded · owner's confirmation pending | RECORDED (change request CR-F-12) |
| T-12 NAS-01 timestamps | N-04 | No change possible: the firmware has no setting | `signed risk acceptance AC-N-04` | signed by the IT manager · review after the Dec. 20 firmware | RECORDED (risk acceptance AC-N-04) |

Produced only in my authorized lab environment; contains no real personal information, credentials or organizational data.

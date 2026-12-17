<!-- TLP:AMBER+STRICT - Lab 3 Part 01 (version 2.1) - tests of the four alerts. Run them only inside your isolated lab, on SRV01 and WS01. -->
# Lab 3 Part 01 - how to test alerts A1 to A4

Replace `<SRV01_IP>` with the address of your SRV01. "Scanner" means your Lab 1 scanner VM (Kali). Use the column of the operating system of SRV01.

| Alert | SRV01 runs Linux | SRV01 runs Windows | Expected on the dashboard |
|---|---|---|---|
| A1 custom rule | From the scanner: `ssh -o PubkeyAuthentication=no root@<SRV01_IP>`, type one wrong password, then Ctrl+C | From the scanner, once: `smbclient -L //<SRV01_IP> -U 'Administrator%Wrong-Lab3'` (French system: `Administrateur`). Or, at the logon screen of SRV01, one wrong password for the built-in administrator account | rule 100100 (Linux) or 100101 (Windows), level 12 |
| A2 built-in rules | From the scanner: `for i in $(seq 1 10); do ssh -o BatchMode=yes -o ConnectTimeout=3 labtest$i@<SRV01_IP> exit; done` | From the scanner: `for i in $(seq 1 10); do smbclient -L //<SRV01_IP> -U "labtest$i%Wrong-Lab3"; done` (from a Windows machine instead: `1..10 \| % { net use \\<SRV01_IP>\IPC$ /user:labtest$_ Wrong-Lab3 }`) | Linux: rule 5710 (level 5) ten times, then 5712 (level 10) - Windows: rule 60122 (level 5), then 60204 (level 10) |
| A3 file integrity monitoring | `echo "# lab3 test" \| sudo tee -a /etc/ssh/sshd_config.d/90-lab2.conf`, wait 10 seconds, then remove that last line: `sudo sed -i '$ d' /etc/ssh/sshd_config.d/90-lab2.conf` | `"version 2" \| Out-File C:\Lab3\watch\hardening_notes.txt`, wait 10 seconds, then write "version 1" again | rule 550 (integrity checksum changed, level 7), twice |
| A4 vulnerability detection | no test: open *Vulnerability Detection > Inventory* for the agent | the same | a list of CVE numbers per agent |

## Test rule 100100 before the live test (Linux rule only)

On the Wazuh server run `sudo /var/ossec/bin/wazuh-logtest`, paste the line below and press Enter. The output must end with rule `100100`, level `12`. Leave with Ctrl+C.

```text
Dec 16 20:00:01 srv01 sshd[1234]: Failed password for root from 10.0.0.5 port 51522 ssh2
```

Rule 100101 reads Windows events, which cannot be pasted as one line: test it live only.

## Notes

- The ten logons of A2 use account names that do not exist (`labtest1` to `labtest10`), so no real account is locked.
- A1 on Windows needs failed logons to be recorded: check B8 of Lab 2 (`auditpol`), value "Success and Failure".
- A1 and A2 on Windows need the scanner to reach TCP port 445 of SRV01: the rule "Lab scanner" of Lab 2 allows it. On Linux, the `ufw` rule of your scanner (Lab 2) allows the SSH tests.
- One wrong password does not lock the administrator account (the lockout threshold of Lab 2 is 5).
- If `/etc/ssh/sshd_config.d/90-lab2.conf` does not exist, use `/etc/ssh/sshd_config` for A3 and remove your test line afterwards.
- Debian 12 or later: SSH logons are written to `/var/log/auth.log` only after `sudo apt install rsyslog`. Without that file, A1 and A2 stay silent on a Linux SRV01 (see the optional block of `agent_ossec_lab3.xml`).

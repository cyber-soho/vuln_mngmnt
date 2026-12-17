420-D05-AB - Lab 3 (version 2.1, Dec. 17, 2026) - starter files for FW01, WS01 and SRV01
TLP:AMBER+STRICT - for your isolated, authorized lab only (Cyber.SoHo Legal Notice v2.0)

These files replace every earlier Lab 3 starter file (Dec. 13 and Dec. 16, 2026).

local_rules_lab3.xml                    Part 01, alert A1: custom rules 100100 (Linux) and 100101 (Windows)
agent_ossec_lab3.xml                    Part 01, alert A3: file integrity monitoring block for the agent of SRV01
                                        (+ optional block for Debian 12 or later: /var/log/auth.log)
alert_tests_lab3.md                     Part 01: the test of each alert, for Linux and for Windows
IRP_vulnerability_playbook_TEMPLATE.md  Part 02: the playbook to complete (triggers T1 to T4)
kev_watch.py                            Part 02: daily KEV watch on your register
products_EXAMPLE.txt                    Part 02: copy it to products.txt and write your own product names
TEST_register.csv, TEST_kev.json        fictional test data, to check that kev_watch.py runs on your computer
README_TEMPLATE.md                      the README of your ZIP file

Check kev_watch.py with the test data (every entry is fictional; this is not CISA data):
  python3 kev_watch.py TEST_register.csv TEST_kev.json 3650 products_EXAMPLE.txt
Expected: one line "IN REGISTER  T-01", one line "NEW - CHECK ... CVE-1900-0003", then the TOTAL line.

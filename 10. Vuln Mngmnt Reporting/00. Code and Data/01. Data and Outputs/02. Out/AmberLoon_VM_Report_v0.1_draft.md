**TLP:AMBER+STRICT**

# AmberLoon Outfitters Inc. - Vulnerability Management Report

## 1. Cover and document control

| Version | Date | Data cut-off | Author | Distribution |
|---|---|---|---|---|
| 0.1 (draft) | 2026-12-19 | 2026-12-18 5:00 p.m. | IT security analyst | CEO - Head of E-commerce - IT administrator - IT technician (AmberLoon only) |

## 2. Executive summary

**As of 2026-12-18, 8 of 16 confirmed vulnerabilities are fixed and verified and the open risk fell from 212 to 104 points (51 % removed); three open items need management decisions before the holiday change freeze.**

- Closed and verified: 8 of 16
- Risk removed: 108 of 212 points (51 %)
- MTTR: 12.1 days - closed on time: 5 of 8
- KEV findings closed within 7 days: 0 of 5 (weak point)

### Top open risks

| ID | Asset | Finding | Risk | Status |
|---|---|---|---|---|
| F-03 | WEB-01 | SQL injection in the product-search plug-in | 25 | Mitigated |
| F-12 | CLOUD-S3 | Storage bucket readable by anyone | 20 | Open |
| F-04 | WEB-01 | Customer portal shows another customer's order (IDOR) | 16 | Open |
| F-08 | NAS-01 | Old firmware on the backup storage | 12 | Scheduled |
| F-10 | WH-PC-01/02 | Windows 10 past end of support (no ESU) | 12 | Exception |

### Decisions requested

1. **F-03** - Approve exception EX-F-03 (plug-in stays off until the fix is deployed on 2027-01-05) or approve an emergency change during the freeze
2. **F-10** - Approve the budget to replace the 2 warehouse PCs before 2027-03-31
3. **F-12** - Cloud account owner applies Block Public Access to CLOUD-S3 before 2027-01-04

## 3. Scope and method

- Targets: the 13 designated addresses of the written authorization (12 internal, 1 public); CLOUD-S3 through the cloud provider's tools.
- Dates: scans of Dec. 5 (tasks T1 to T6); re-scans of Dec. 15 and 16 after the patch window and the hardening.
- Tools: Nessus Essentials Plus and Greenbone Community Edition on Kali; credentialed scans with AMBERLOON\svc-vmscan (Windows) and SSH (Linux); application tests for F-03 and F-04.
- Limitations: CLOUD-S3 is out of reach of network scanners; the scan login failed on WS-02 (WMI rule); N-06 waits for the vendor's answer.

## 4. Results summary

| Status | Findings |
|---|---|
| Open | 2 |
| Scheduled | 2 |
| Mitigated | 1 |
| Fixed - not verified | 1 |
| Closed - verified | 8 |
| Exception | 1 |
| Risk accepted | 1 |

| Date | Open risk points |
|---|---|
| 2026-12-01 | 69 |
| 2026-12-05 | 212 |
| 2026-12-08 | 212 |
| 2026-12-12 | 212 |
| 2026-12-15 | 165 |
| 2026-12-16 | 104 |
| 2026-12-18 | 104 |

## 5. Detailed findings (summary table)

| Priority | ID | Asset | Identifier | CVSS (version) | Risk | Status |
|---|---|---|---|---|---|---|
| P1 | F-01 | WEB-01 | CVE-2021-44228 | 10.0 (3.1) | 25 | Closed - verified |
| P1 | F-03 | WEB-01 | CWE-89 | 9.8 (3.1 (analyst)) | 25 | Mitigated |
| P1 | F-02 | WEB-01 | CVE-2024-6387 | 8.1 (3.1) | 20 | Closed - verified |
| P1 | F-12 | CLOUD-S3 | CWE-732 | 7.5 (3.1) | 20 | Open |
| P1 | F-05 | DB-01 | CVE-2024-1086 | 7.8 (3.1) | 15 | Closed - verified |
| P2 | F-04 | WEB-01 | CWE-639 | 6.5 (3.1 (analyst)) | 16 | Open |
| P2 | F-07 | FS-01 | CWE-668 | 8.0 (3.1 (analyst)) | 16 | Closed - verified |
| P2 | F-06 | FS-01 | CVE-2026-96951 | 8.8 (3.1) | 12 | Closed - verified |
| P2 | F-10 | WH-PC-01/02 | CVE-2026-96951 | 10.0 (3.1 (scanner rule)) | 12 | Exception |
| P2 | F-11 | WS-01/02/03 | CVE-2023-26369 | 7.8 (3.1) | 9 | Fixed - not verified |
| P3 | F-08 | NAS-01 | CWE-1104 | 6.5 (3.1) | 12 | Scheduled |
| P3 | N-01 | FS-01 | CWE-300 | 5.3 (3.1) | 12 | Closed - verified |
| P4 | N-02 | DC-01 | CWE-327 | 4.3 (2.0) | 8 | Scheduled |
| P4 | F-09 | PRN-01 | CWE-1392 | 5.3 (3.1) | 6 | Closed - verified |
| P4 | N-03 | DB-01 | CWE-200 | 2.6 (2.0) | 2 | Closed - verified |
| P4 | N-04 | NAS-01 | CWE-200 | 2.6 (2.0) | 2 | Risk accepted |

## 6. Remediation plan and status

| Due | ID | Owner | Status |
|---|---|---|---|
| 2026-12-08 (late) | F-10 | IT technician | Exception |
| 2026-12-12 (late) | F-11 | IT technician | Fixed - not verified |
| 2026-12-20 | F-03 | Web developer | Mitigated |
| 2027-01-04 | F-12 | Cloud account owner | Open |
| 2027-03-05 | F-04 | Web developer | Open |
| 2027-03-05 | F-08 | IT technician | Scheduled |
| 2027-03-05 | N-02 | IT administrator | Scheduled |
| - | N-06 | IT administrator | Unconfirmed |

## 7. Exceptions and risk acceptances

| ID | Record | Status | Evidence |
|---|---|---|---|
| F-03 | EX-F-03 (requested) | Mitigated | Plug-in disabled on 2026-12-09 (the store uses its basic search); developer fix with parameterized queries in test |
| F-10 | EX-F-10 (ends 2027-03-31) | Exception | Both PCs isolated by FW-01 since 2026-12-16 (warehouse paths 10 -> 4 ports); exception signed until 2027-03-31 |
| F-12 | CR-F-12 | Open | Change request CR-F-12 (Block Public Access) sent to the cloud account owner on 2026-12-16; no answer yet |
| N-04 | AC-N-04 (review 2027-06-03) | Risk accepted | AC-N-04 signed on 2026-12-16: the setting does not exist on the appliance; review on 2027-06-03 |

## 8. Appendices

- A - Evidence index (Example 1: c10_audit_index.csv)
- B - Quality check of the findings (Example 2: c10_finding_qc.csv)
- C - Definitions of the measures (Example 3: c10_metrics_dec18.csv)
- D - Scanner reports of Labs 1 and 2


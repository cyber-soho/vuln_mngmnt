# AmberLoon - Vulnerability management - executive view

TLP:AMBER+STRICT - data cut-off 2026-12-18 17:00

- Confirmed vulnerabilities: **16** - closed and verified: **8**
- Open risk: **104** of 212 risk points (51 % of the risk removed)

## Top 5 open risks

1. F-03 (25 points) - WEB-01: SQL injection in the product-search plug-in - status: Mitigated
2. F-12 (20 points) - CLOUD-S3: Storage bucket readable by anyone - status: Open
3. F-04 (16 points) - WEB-01: Customer portal shows another customer's order (IDOR) - status: Open
4. F-08 (12 points) - NAS-01: Old firmware on the backup storage - status: Scheduled
5. F-10 (12 points) - WH-PC-01/02: Windows 10 past end of support (no ESU) - status: Exception

## Decisions requested

- **F-03**: Approve exception EX-F-03 (plug-in stays off until the fix is deployed on 2027-01-05) or approve an emergency change during the freeze
- **F-10**: Approve the budget to replace the 2 warehouse PCs before 2027-03-31
- **F-12**: Cloud account owner applies Block Public Access to CLOUD-S3 before 2027-01-04

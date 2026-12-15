# Exception EX-F-10 - Windows 10 past end of support on WH-PC-01 and WH-PC-02

- Finding: F-10 (Windows 10 support ended on Oct. 14, 2025)
- Reason: the warehouse inventory application (StockSync client) runs only on these computers; replacement needs a budget decision
- Owner who accepts the risk: Logistics manager (business owner), with the IT manager
- Compensating controls (proven 2026-12-16): R9a (DB-01:8443 only), R9b (DC-01:53/88/389 only), R9c deny-log; e-mail attachments and web downloads blocked for the warehouse accounts; from WH-PC-01, FS-01:445 not reachable
- Decision expected: replacement or Extended Security Updates, by management, before 2027-01-31
- Review: 2027-01-12 (Lab 3 Part 03) - End date: 2027-03-31
- Approved: 2026-12-16

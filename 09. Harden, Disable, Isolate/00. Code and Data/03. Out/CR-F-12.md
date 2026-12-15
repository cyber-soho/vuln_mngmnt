# Change request CR-F-12 - public cloud bucket (CLOUD-S3)

- Finding: F-12 (bucket readable by anyone)
- System owner: owner of the AWS account (Head of E-commerce)
- Change: turn on S3 Block Public Access for the bucket; move the order exports to a private bucket
- Reason: exports must never be public; out of scope for our network scanners
- Rollback: turn Block Public Access off for that bucket only, with the owner's approval
- Requested: 2026-12-16 - Window proposed: 2026-12-18

# Security policy

## Supported versions

Only the latest released minor version receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/dmarcsum/security/advisories/new)
("Report a vulnerability" on the Security tab). Do not open a public issue
for security problems.

Useful details: the dmarcsum version, the command line you ran and, if
possible, a minimal synthetic input file that reproduces the problem. Please
strip real IP addresses and domains from samples you attach.

dmarcsum parses untrusted input (DMARC reports are sent by third parties), so
crashes, hangs, unbounded memory use or decompression bombs that bypass the
built-in limits are all considered security issues.

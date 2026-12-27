# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Parser for DMARC aggregate reports (RFC 7489) that tolerates the RFC 9990
  (DMARCbis) schema additions.
- Extraction from raw XML, gzip, zip, `.eml` and mbox input with format
  detection by content, nested containers and resource limits against
  decompression bombs.
- Summaries per source IP, reporting organisation and header From domain,
  with deduplication by (organisation, report ID), date and domain filters
  and a top failing sources list.
- `dmarcsum` command with table, JSON and CSV output, `--fail-on`
  thresholds, optional reverse DNS (`--resolve`), `--strict` and `-q`.
- Release binaries for Linux (amd64, arm64), macOS (amd64, arm64) and
  Windows (amd64) with `SHA256SUMS`.

[Unreleased]: https://github.com/thanhan92f1/dmarcsum/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/dmarcsum/releases/tag/v0.1.0

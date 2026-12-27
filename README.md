# dmarcsum

[![CI](https://github.com/thanhan92f1/dmarcsum/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/dmarcsum/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/thanhan92f1/dmarcsum.svg)](https://pkg.go.dev/github.com/thanhan92f1/dmarcsum)

Offline summaries of DMARC aggregate (RUA) reports, in one static binary
with no dependencies.

```console
$ dmarcsum ~/Downloads/dmarc-reports/
DMARC aggregate report summary
Period:        2025-12-01 00:00 to 2025-12-10 23:59 UTC
Reports:       3
Records:       7
Messages:      182
DMARC:         153 pass, 29 fail (15.9% fail)
DKIM aligned:  150 pass, 32 fail
SPF aligned:   153 pass, 29 fail
Disposition:   none 125, pass 30, quarantine 15, reject 12

Top failing sources
SOURCE IP     MESSAGES  DMARC FAIL  FAIL %  DKIM FAIL  SPF FAIL  DISPOSITION              NAMES
198.51.100.7  20        20          100.0%  20         20        quarantine 15, reject 5
203.0.113.99  7         7           100.0%  7          7         reject 7
2001:db8::25  2         2           100.0%  2          2         none 2

Reporting organisations
...```

## Why

If you publish a DMARC record with a `rua=` address, mailbox providers send
you aggregate reports every day. They are XML documents
([RFC 7489](https://www.rfc-editor.org/rfc/rfc7489#appendix-C), now
[RFC 9990](https://www.rfc-editor.org/rfc/rfc9990)) wrapped in `.gz` or
`.zip` attachments, one per receiver per day, and they are hard to read by
hand.

The popular open-source analysers are full stacks: for example
[parsedmarc](https://github.com/domainaware/parsedmarc) is a Python
application usually deployed with Elasticsearch/OpenSearch and a dashboard.
Hosted services require sending your mail-flow data to a third party. Many
people only want to point a small tool at a folder of downloaded reports and
see which sources fail alignment, or have a cron job alert when the failure
rate jumps.

dmarcsum is that tool:

* reads `.xml`, `.xml.gz`, `.zip`, and `.eml`/`.mbox` messages with the
  report attached, from files, whole directories or standard input. The
  format is detected from the content, so misnamed attachments work;
* understands the RFC 7489 schema and tolerates RFC 9990 (DMARCbis)
  additions: the `urn:ietf:params:xml:ns:dmarc-2.0` namespace, `version`,
  `generator`, `np`, `testing`, `discovery_method`, `human_result`,
  `extensions`, and the `pass` disposition;
* deduplicates reports by reporting organisation and report ID;
* summarises DKIM/SPF alignment and policy disposition per source IP,
  reporting organisation and header From domain, and lists the top failing
  sources;
* prints a table, JSON or CSV;
* filters by date range and domain;
* exits non-zero when a `--fail-on` threshold is crossed, for monitoring;
* never touches the network unless you ask for reverse DNS (`--resolve`);
* bounds every decompression step against zip/gzip bombs and oversized XML.

## Install

Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/thanhan92f1/dmarcsum/releases) and verify
it against `SHA256SUMS`:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Or build from source with Go 1.22 or newer:

```sh
go install github.com/thanhan92f1/dmarcsum/cmd/dmarcsum@latest
```

## Usage

```text
dmarcsum [flags] PATH...
```

`PATH` is a file, a directory (searched recursively; hidden files and
directories are skipped) or `-` for standard input. Flags may appear before
or after paths.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-f`, `--format` | `table` | `table`, `json` or `csv` |
| `--since DATE` | | only reports whose period ends on or after DATE (`YYYY-MM-DD` or RFC 3339, UTC) |
| `--until DATE` | | only reports whose period starts on or before DATE (a plain date includes that whole day) |
| `--domain D` | | only records whose header From or policy domain is D or a subdomain of D; repeatable or comma-separated |
| `--top N` | `10` | rows per table section and entries in `top_failing` (0 = all) |
| `--fail-on T` | | exit 1 if more than T messages failed DMARC, or more than T% if T ends with `%` |
| `--resolve` | off | add reverse DNS names of source IPs (performs DNS queries) |
| `--resolve-timeout` | `15s` | overall time limit for `--resolve` |
| `--max-size MiB` | `32` | largest decompressed report accepted |
| `--strict` | off | exit 2 if any input could not be parsed |
| `-q` | off | do not print warnings about unparsable input |
| `--version` | | print the version |

Exit status: `0` success, `1` `--fail-on` threshold exceeded, `2` usage
error, unreadable path, no readable report at all, or warnings with
`--strict`. Unparsable files are reported on standard error and skipped, so a
single broken attachment does not hide the rest.

### Examples

Summarise an export of a reports mailbox:

```sh
dmarcsum ~/Mail/dmarc.mbox
```

Last week's reports for one domain as JSON:

```sh
dmarcsum --domain example.com --since 2025-12-01 --until 2025-12-07 -f json reports/ > week.json
jq '.top_failing[] | {key, dmarc_fail}' week.json
```

All groups as CSV for a spreadsheet (formula-like cells are prefixed with
`'` to prevent CSV injection, because report contents come from third
parties):

```sh
dmarcsum -f csv reports/ > dmarc.csv
```

Cron/monitoring: alert when more than 2% of messages fail DMARC:

```sh
dmarcsum -q --fail-on 2% /var/mail/dmarc/new/ > /dev/null || echo "DMARC failures above 2%"
```

### What the numbers mean

* All counters are message counts (the sum of `<count>` of matching
  records), not record counts.
* **DKIM aligned / SPF aligned** use `policy_evaluated/dkim` and
  `policy_evaluated/spf`, i.e. the receiver's DMARC-aligned verdict, not the
  raw results in `auth_results`.
* **DMARC pass** means DKIM aligned pass *or* SPF aligned pass.
* **Disposition** is what the receiver did (`none`, `quarantine`, `reject`,
  and `pass` in RFC 9990 reports); records without one count as `unknown`.
* Reports with the same reporting organisation (case-insensitive) and
  `report_id` are counted once.

### JSON output

The JSON document contains `reports`, `duplicates`, `records`, `begin`,
`end`, `total`, `sources`, `reporting_orgs`, `header_from` (all groups,
ordered by message count), `top_failing` (limited by `--top`),
`dmarc_fail_rate` (0 to 1) and `generator`. Each group has `key`, optional
`names` (with `--resolve`), `messages`, `dmarc_pass`, `dmarc_fail`,
`dkim_aligned_pass`, `dkim_aligned_fail`, `spf_aligned_pass`,
`spf_aligned_fail` and `dispositions`.

## Library

```go
import "github.com/thanhan92f1/dmarcsum"

srcs, err := dmarcsum.ExtractFile("reports/", dmarcsum.DefaultLimits())
// err joins one *dmarcsum.ExtractError per unparsable part; srcs still
// holds every report that could be read.
sum := dmarcsum.Summarize(dmarcsum.Reports(srcs), dmarcsum.Filter{Domains: []string{"example.com"}})
for _, g := range sum.TopFailing(5) {
	fmt.Println(g.Key, g.DMARCFail)
}
```

See the [package documentation](https://pkg.go.dev/github.com/thanhan92f1/dmarcsum).

## Safety limits

Reports are untrusted input. By default dmarcsum reads at most 64 MiB per
input file, 32 MiB per decompressed XML document (`--max-size`), 256 MiB of
decompressed data per input file in total, 1000 archive members or MIME
parts per input file and 4 nested container levels. Go's `encoding/xml` does
not expand external entities or DTD-defined entities, so XXE and "billion
laughs" attacks do not apply. Control characters in report fields are
replaced before they are printed to the terminal.

## Limitations

* Only aggregate (RUA) reports are supported; forensic/failure (RUF)
  reports are ignored.
* dmarcsum does not fetch mail. Export the reports folder as mbox, save the
  attachments, or pipe a message into `dmarcsum -`.
* XML encodings other than UTF-8, US-ASCII and ISO-8859-1/Windows-1252 are
  rejected (Windows-1252 is decoded as ISO-8859-1).
* mbox splitting relies on `From ` separator lines; malformed mbox files
  where body lines starting with `From ` are not quoted may be split in the
  wrong place.
* Deduplication needs a `report_id`; reports without one are never merged.
* No IP geolocation or ASN lookup (that would need a database or network
  access); use `--resolve` for PTR names.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see
[SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).

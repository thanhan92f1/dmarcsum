# dmarcsum

Offline summaries of DMARC aggregate (RUA) reports, in one static binary.

> Status: early development. The first release will be v0.1.0.

## Why

If you publish a DMARC record with a `rua=` address, mailbox providers send
you aggregate reports every day. They are XML documents (RFC 7489, now
RFC 9990 "DMARCbis") wrapped in `.gz` or `.zip` attachments, and they are
hard to read by hand: one report per receiver per day, each with a list of
source IPs, counts and SPF/DKIM results.

The popular open-source analysers are full stacks (for example parsedmarc is a
Python application usually deployed with Elasticsearch/OpenSearch and
Grafana/Kibana), and the hosted dashboards require handing your mail flow data
to a third party. Many people just want to point a small tool at a folder of
downloaded reports and see which sources fail alignment.

dmarcsum aims to be that tool:

* reads `.xml`, `.xml.gz`, `.zip`, and `.eml`/`.mbox` messages with the report
  attached, from files or whole directories;
* understands the RFC 7489 schema and tolerates the newer RFC 9990 fields;
* deduplicates reports, summarises by source IP, reporting organisation and
  header From domain;
* prints a table, JSON or CSV, and can fail a monitoring job when the failure
  rate crosses a threshold;
* never touches the network unless you ask for reverse DNS.

## License

MIT, see [LICENSE](LICENSE).

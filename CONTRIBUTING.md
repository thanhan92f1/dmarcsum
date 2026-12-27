# Contributing

Thanks for your interest in dmarcsum.

## Ground rules

* dmarcsum has no third-party dependencies and should stay that way unless
  there is a very strong reason.
* Test data must be synthetic. Use documentation address ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and
  the reserved domains `example.com`, `example.net`, `example.org`. Never add
  a real report.
* Every behaviour change needs a test. Parser changes should also add a seed
  to the fuzz corpus when they cover a new shape of input.

## Development

```sh
go vet ./...
go test -race ./...
go test -run '^$' -fuzz FuzzParse -fuzztime 30s .
golangci-lint run
```

CI runs the same commands on Linux, macOS and Windows with Go 1.22, 1.23 and
the latest stable release.

## Pull requests

Keep pull requests focused, describe the motivation, and update
`CHANGELOG.md` under "Unreleased".

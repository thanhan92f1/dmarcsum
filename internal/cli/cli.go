// Package cli implements the dmarcsum command line interface.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/thanhan92f1/dmarcsum"
)

// Exit codes.
const (
	ExitOK        = 0 // summary printed, threshold (if any) not exceeded
	ExitThreshold = 1 // --fail-on threshold exceeded
	ExitError     = 2 // usage error, unreadable input, or --strict warnings
)

// Version is printed by --version; main sets it from build information.
var Version = "dev"

// lookupAddr is replaced in tests.
var lookupAddr dmarcsum.LookupAddrFunc = net.DefaultResolver.LookupAddr

const usageText = `Usage: dmarcsum [flags] PATH...

Summarise DMARC aggregate (RUA) reports. PATH may be a file (.xml, .xml.gz,
.zip, .eml, .mbox; the format is detected from the content), a directory
(searched recursively, hidden entries skipped) or "-" for standard input.

Flags:
`

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

type options struct {
	format         string
	since, until   string
	domains        stringList
	top            int
	failOn         string
	resolve        bool
	resolveTimeout time.Duration
	maxSizeMiB     int64
	strict         bool
	quiet          bool
	version        bool
}

// Run executes the command with args (excluding the program name) and
// returns the process exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var opt options
	fs := flag.NewFlagSet("dmarcsum", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usageText)
		fs.PrintDefaults()
		fmt.Fprint(stderr, "\nExit status: 0 ok, 1 --fail-on threshold exceeded, 2 error.\n")
	}
	fs.StringVar(&opt.format, "format", "table", "output `format`: table, json or csv")
	fs.StringVar(&opt.format, "f", "table", "shorthand for --format")
	fs.StringVar(&opt.since, "since", "", "only reports whose period ends on or after `DATE` (YYYY-MM-DD or RFC 3339, UTC)")
	fs.StringVar(&opt.until, "until", "", "only reports whose period starts on or before `DATE` (a plain date includes the whole day)")
	fs.Var(&opt.domains, "domain", "only records for this header From or policy `domain` and its subdomains (repeatable, comma-separated)")
	fs.IntVar(&opt.top, "top", 10, "rows per table section and in top_failing (0 = all)")
	fs.StringVar(&opt.failOn, "fail-on", "", "exit 1 if DMARC-failing messages exceed `N` (a count) or N% (a share of all messages)")
	fs.BoolVar(&opt.resolve, "resolve", false, "look up reverse DNS names of source IPs (network access)")
	fs.DurationVar(&opt.resolveTimeout, "resolve-timeout", 15*time.Second, "overall time limit for --resolve")
	fs.Int64Var(&opt.maxSizeMiB, "max-size", 32, "maximum decompressed size of one report in `MiB`")
	fs.BoolVar(&opt.strict, "strict", false, "exit 2 if any input could not be parsed")
	fs.BoolVar(&opt.quiet, "q", false, "do not print warnings about unparsable input")
	fs.BoolVar(&opt.version, "version", false, "print version and exit")

	paths, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitError
	}
	if opt.version {
		fmt.Fprintf(stdout, "dmarcsum %s\n", Version)
		return ExitOK
	}

	filter, th, err := opt.validate()
	if err == nil && len(paths) == 0 {
		err = errors.New("no input; give at least one file, directory or -")
	}
	if err != nil {
		fmt.Fprintf(stderr, "dmarcsum: %v\n", err)
		fmt.Fprint(stderr, "Run 'dmarcsum -h' for usage.\n")
		return ExitError
	}

	lim := dmarcsum.DefaultLimits()
	lim.MaxXMLBytes = opt.maxSizeMiB << 20
	if lim.MaxInputBytes < lim.MaxXMLBytes {
		lim.MaxInputBytes = lim.MaxXMLBytes
	}
	if lim.MaxTotalBytes < 4*lim.MaxXMLBytes {
		lim.MaxTotalBytes = 4 * lim.MaxXMLBytes
	}

	var (
		reports  []*dmarcsum.Report
		warnings []error
	)
	for _, p := range paths {
		var (
			srcs []dmarcsum.Source
			err  error
		)
		if p == "-" {
			srcs, err = dmarcsum.ExtractReader("<stdin>", stdin, lim)
		} else {
			if _, statErr := os.Stat(p); statErr != nil {
				fmt.Fprintf(stderr, "dmarcsum: %v\n", statErr)
				return ExitError
			}
			srcs, err = dmarcsum.ExtractFile(p, lim)
		}
		reports = append(reports, dmarcsum.Reports(srcs)...)
		warnings = append(warnings, flatten(err)...)
	}
	if !opt.quiet {
		for _, w := range warnings {
			fmt.Fprintf(stderr, "dmarcsum: warning: %s\n", sanitize(w.Error()))
		}
	}
	if len(reports) == 0 && len(warnings) > 0 {
		fmt.Fprintf(stderr, "dmarcsum: no report could be read (%d errors)\n", len(warnings))
		return ExitError
	}

	sum := dmarcsum.Summarize(reports, filter)
	if opt.resolve {
		rctx, cancel := context.WithTimeout(ctx, opt.resolveTimeout)
		sum.ResolveNames(rctx, lookupAddr, 8)
		cancel()
	}

	switch opt.format {
	case "json":
		err = writeJSON(stdout, sum, opt.top)
	case "csv":
		err = writeCSV(stdout, sum)
	default:
		err = writeTable(stdout, sum, opt.top)
	}
	if err != nil {
		fmt.Fprintf(stderr, "dmarcsum: writing output: %v\n", err)
		return ExitError
	}

	if sum.Reports == 0 && !opt.quiet {
		fmt.Fprint(stderr, "dmarcsum: warning: no reports matched\n")
	}
	if opt.strict && len(warnings) > 0 {
		fmt.Fprintf(stderr, "dmarcsum: %d inputs could not be parsed (--strict)\n", len(warnings))
		return ExitError
	}
	if th != nil && th.exceeded(sum.Total) {
		fmt.Fprintf(stderr, "dmarcsum: threshold exceeded: %d of %d messages failed DMARC (%.2f%%), limit %s\n",
			sum.Total.DMARCFail, sum.Total.Messages, 100*sum.Total.FailRate(), opt.failOn)
		return ExitThreshold
	}
	return ExitOK
}

// parseInterspersed allows flags after positional arguments
// ("dmarcsum reports/ --format json"). Everything after "--" is positional.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for i, a := range args {
		if a == "--" {
			rest = args[i+1:]
			args = args[:i]
			break
		}
	}
	var paths []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		paths = append(paths, args[0])
		args = args[1:]
	}
	return append(paths, rest...), nil
}

func (o *options) validate() (dmarcsum.Filter, *threshold, error) {
	var f dmarcsum.Filter
	switch o.format {
	case "table", "json", "csv":
	default:
		return f, nil, fmt.Errorf("unknown format %q (want table, json or csv)", o.format)
	}
	var err error
	if o.since != "" {
		if f.Since, err = parseDate(o.since, false); err != nil {
			return f, nil, fmt.Errorf("--since: %w", err)
		}
	}
	if o.until != "" {
		if f.Until, err = parseDate(o.until, true); err != nil {
			return f, nil, fmt.Errorf("--until: %w", err)
		}
	}
	if !f.Since.IsZero() && !f.Until.IsZero() && f.Until.Before(f.Since) {
		return f, nil, errors.New("--until is before --since")
	}
	f.Domains = o.domains
	if o.top < 0 {
		return f, nil, errors.New("--top must not be negative")
	}
	if o.maxSizeMiB <= 0 || o.maxSizeMiB > 4096 {
		return f, nil, errors.New("--max-size must be between 1 and 4096 MiB")
	}
	if o.resolveTimeout <= 0 {
		return f, nil, errors.New("--resolve-timeout must be positive")
	}
	var th *threshold
	if o.failOn != "" {
		if th, err = parseThreshold(o.failOn); err != nil {
			return f, nil, fmt.Errorf("--fail-on: %w", err)
		}
	}
	return f, th, nil
}

func parseDate(s string, endOfDay bool) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid date %q (want YYYY-MM-DD or RFC 3339)", s)
	}
	if endOfDay {
		t = t.Add(24*time.Hour - time.Second)
	}
	return t, nil
}

// threshold is either an absolute number of failing messages or a share.
type threshold struct {
	count   int64
	percent float64
	isRate  bool
}

func parseThreshold(s string) (*threshold, error) {
	s = strings.TrimSpace(s)
	if p, ok := strings.CutSuffix(s, "%"); ok {
		v, err := strconv.ParseFloat(strings.TrimSpace(p), 64)
		if err != nil || v < 0 || v > 100 {
			return nil, fmt.Errorf("invalid percentage %q", s)
		}
		return &threshold{percent: v, isRate: true}, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return nil, fmt.Errorf("invalid count %q (want e.g. 100 or 2.5%%)", s)
	}
	return &threshold{count: n}, nil
}

func (t *threshold) exceeded(s dmarcsum.Stats) bool {
	if t.isRate {
		return 100*s.FailRate() > t.percent
	}
	return s.DMARCFail > t.count
}

// flatten splits joined errors into their leaves.
func flatten(err error) []error {
	if err == nil {
		return nil
	}
	var j interface{ Unwrap() []error }
	if errors.As(err, &j) {
		var out []error
		for _, e := range j.Unwrap() {
			out = append(out, flatten(e)...)
		}
		return out
	}
	return []error{err}
}

package cli

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/thanhan92f1/dmarcsum"
)

// jsonSummary is the document written by --format json.
type jsonSummary struct {
	*dmarcsum.Summary
	Generator     string           `json:"generator"`
	DMARCFailRate float64          `json:"dmarc_fail_rate"`
	TopFailing    []dmarcsum.Group `json:"top_failing"`
}

func writeJSON(w io.Writer, sum *dmarcsum.Summary, top int) error {
	fixNil(sum)
	doc := jsonSummary{
		Generator:     "dmarcsum " + Version,
		Summary:       sum,
		DMARCFailRate: sum.Total.FailRate(),
		TopFailing:    sum.TopFailing(top),
	}
	if doc.TopFailing == nil {
		doc.TopFailing = []dmarcsum.Group{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// fixNil replaces nil slices and maps so that JSON consumers always see
// arrays and objects rather than null.
func fixNil(sum *dmarcsum.Summary) {
	if sum.Total.Dispositions == nil {
		sum.Total.Dispositions = map[string]int64{}
	}
	if sum.Sources == nil {
		sum.Sources = []dmarcsum.Group{}
	}
	if sum.Orgs == nil {
		sum.Orgs = []dmarcsum.Group{}
	}
	if sum.HeaderFrom == nil {
		sum.HeaderFrom = []dmarcsum.Group{}
	}
}

var csvHeader = []string{
	"section", "key", "names", "messages",
	"dmarc_pass", "dmarc_fail", "dmarc_fail_rate",
	"dkim_aligned_pass", "dkim_aligned_fail", "spf_aligned_pass", "spf_aligned_fail",
	"disposition_none", "disposition_quarantine", "disposition_reject", "disposition_other",
}

// writeCSV writes one row for the total and one per group, without the
// --top limit, so the output can be loaded into a spreadsheet or database.
func writeCSV(w io.Writer, sum *dmarcsum.Summary) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	rows := [][]string{csvRow("total", dmarcsum.Group{Stats: sum.Total})}
	for _, sec := range []struct {
		name   string
		groups []dmarcsum.Group
	}{
		{"source_ip", sum.Sources},
		{"reporting_org", sum.Orgs},
		{"header_from", sum.HeaderFrom},
	} {
		for _, g := range sec.groups {
			rows = append(rows, csvRow(sec.name, g))
		}
	}
	if err := cw.WriteAll(rows); err != nil {
		return err
	}
	return cw.Error()
}

func csvRow(section string, g dmarcsum.Group) []string {
	d := g.Dispositions
	other := int64(0)
	for k, v := range d {
		switch k {
		case "none", "quarantine", "reject":
		default:
			other += v
		}
	}
	i := func(n int64) string { return strconv.FormatInt(n, 10) }
	return []string{
		section, csvSafe(g.Key), csvSafe(strings.Join(g.Names, " ")), i(g.Messages),
		i(g.DMARCPass), i(g.DMARCFail), strconv.FormatFloat(g.FailRate(), 'f', 4, 64),
		i(g.DKIMPass), i(g.DKIMFail), i(g.SPFPass), i(g.SPFFail),
		i(d["none"]), i(d["quarantine"]), i(d["reject"]), i(other),
	}
}

// csvSafe defuses spreadsheet formula injection: report contents come from
// third parties, and a reporting org named "=HYPERLINK(...)" must not turn
// into a live formula when the CSV is opened.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// sanitize replaces control characters so that hostile report contents
// cannot inject terminal escape sequences or break table layout.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

func writeTable(w io.Writer, sum *dmarcsum.Summary, top int) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	t := sum.Total

	fmt.Fprintln(tw, "DMARC aggregate report summary")
	fmt.Fprintf(tw, "Period:\t%s\n", period(sum.Begin, sum.End))
	dup := ""
	if sum.Duplicates > 0 {
		dup = fmt.Sprintf(" (%d duplicates skipped)", sum.Duplicates)
	}
	fmt.Fprintf(tw, "Reports:\t%d%s\n", sum.Reports, dup)
	fmt.Fprintf(tw, "Records:\t%d\n", sum.Records)
	fmt.Fprintf(tw, "Messages:\t%d\n", t.Messages)
	fmt.Fprintf(tw, "DMARC:\t%d pass, %d fail (%s fail)\n", t.DMARCPass, t.DMARCFail, pct(t.FailRate()))
	fmt.Fprintf(tw, "DKIM aligned:\t%d pass, %d fail\n", t.DKIMPass, t.DKIMFail)
	fmt.Fprintf(tw, "SPF aligned:\t%d pass, %d fail\n", t.SPFPass, t.SPFFail)
	fmt.Fprintf(tw, "Disposition:\t%s\n", dispositions(t.Dispositions))

	failing := sum.TopFailing(top)
	if len(failing) > 0 {
		fmt.Fprintln(tw, "\nTop failing sources")
		fmt.Fprintln(tw, "SOURCE IP\tMESSAGES\tDMARC FAIL\tFAIL %\tDKIM FAIL\tSPF FAIL\tDISPOSITION\tNAMES")
		for _, g := range failing {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%d\t%d\t%s\t%s\n", sanitize(g.Key), g.Messages, g.DMARCFail,
				pct(g.FailRate()), g.DKIMFail, g.SPFFail, dispositions(g.Dispositions), sanitize(strings.Join(g.Names, " ")))
		}
	}
	groupTable(tw, "Reporting organisations", "ORGANISATION", sum.Orgs, top)
	groupTable(tw, "Header From domains", "HEADER FROM", sum.HeaderFrom, top)
	groupTable(tw, "Sources by volume", "SOURCE IP", sum.Sources, top)
	return tw.Flush()
}

func groupTable(w io.Writer, title, keyHeader string, groups []dmarcsum.Group, top int) {
	if len(groups) == 0 {
		return
	}
	shown := groups
	if top > 0 && len(shown) > top {
		shown = shown[:top]
	}
	fmt.Fprintf(w, "\n%s", title)
	if len(shown) < len(groups) {
		fmt.Fprintf(w, " (top %d of %d)", len(shown), len(groups))
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s\tMESSAGES\tDMARC PASS\tDMARC FAIL\tFAIL %%\tDKIM PASS\tSPF PASS\n", keyHeader)
	for _, g := range shown {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%s\t%d\t%d\n", sanitize(g.Key), g.Messages, g.DMARCPass, g.DMARCFail,
			pct(g.FailRate()), g.DKIMPass, g.SPFPass)
	}
}

func period(begin, end time.Time) string {
	if begin.IsZero() && end.IsZero() {
		return "unknown"
	}
	const layout = "2006-01-02 15:04"
	return begin.UTC().Format(layout) + " to " + end.UTC().Format(layout) + " UTC"
}

func pct(rate float64) string { return strconv.FormatFloat(100*rate, 'f', 1, 64) + "%" }

func dispositions(m map[string]int64) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", sanitize(k), m[k]))
	}
	return strings.Join(parts, ", ")
}

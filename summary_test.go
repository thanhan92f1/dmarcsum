package dmarcsum

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func loadAll(t *testing.T) []*Report {
	t.Helper()
	var out []*Report
	for _, name := range []string{"rfc7489.xml", "dmarcbis.xml", "example-net.xml"} {
		rep, err := Parse(strings.NewReader(string(readTestdata(t, name))), 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out = append(out, rep)
	}
	return out
}

func TestSummarizeTotals(t *testing.T) {
	reports := loadAll(t)
	// Feed the first report twice to exercise de-duplication.
	reports = append(reports, reports[0])
	sum := Summarize(reports, Filter{})

	if sum.Reports != 3 || sum.Duplicates != 1 || sum.Records != 7 {
		t.Fatalf("reports=%d duplicates=%d records=%d", sum.Reports, sum.Duplicates, sum.Records)
	}
	counters := func(s Stats) [7]int64 {
		return [7]int64{s.Messages, s.DMARCPass, s.DMARCFail, s.DKIMPass, s.DKIMFail, s.SPFPass, s.SPFFail}
	}
	if got, want := counters(sum.Total), [7]int64{182, 153, 29, 150, 32, 153, 29}; got != want {
		t.Errorf("total counters = %v, want %v", got, want)
	}
	wantDisp := map[string]int64{"none": 125, "quarantine": 15, "pass": 30, "reject": 12}
	if len(sum.Total.Dispositions) != len(wantDisp) {
		t.Errorf("dispositions = %v, want %v", sum.Total.Dispositions, wantDisp)
	}
	for k, v := range wantDisp {
		if sum.Total.Dispositions[k] != v {
			t.Errorf("disposition %s = %d, want %d", k, sum.Total.Dispositions[k], v)
		}
	}
	if !sum.Begin.Equal(time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("begin = %v", sum.Begin)
	}
	if !sum.End.Equal(time.Date(2025, 12, 10, 23, 59, 59, 0, time.UTC)) {
		t.Errorf("end = %v", sum.End)
	}
	if got := sum.Total.FailRate(); got < 0.159 || got > 0.16 {
		t.Errorf("fail rate = %v", got)
	}
}

func TestSummarizeGroups(t *testing.T) {
	sum := Summarize(loadAll(t), Filter{})
	keys := func(gs []Group) string {
		var k []string
		for _, g := range gs {
			k = append(k, g.Key)
		}
		return strings.Join(k, ",")
	}
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"sources", keys(sum.Sources), "192.0.2.10,198.51.100.7,203.0.113.99,203.0.113.5,2001:db8::25"},
		{"orgs", keys(sum.Orgs), "Mail Receiver Example,Another Receiver"},
		{"header from", keys(sum.HeaderFrom), "example.com,example.net,mail.example.com"},
		{"top failing", keys(sum.TopFailing(0)), "198.51.100.7,203.0.113.99,2001:db8::25"},
		{"top failing 2", keys(sum.TopFailing(2)), "198.51.100.7,203.0.113.99"},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %s, want %s", tt.name, tt.got, tt.want)
		}
	}
	if s := sum.Sources[1]; s.Messages != 20 || s.DMARCFail != 20 || s.Dispositions["reject"] != 5 {
		t.Errorf("198.51.100.7 stats = %+v", s)
	}
}

func TestSummarizeFilters(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2025, 12, d, 0, 0, 0, 0, time.UTC) }
	tests := []struct {
		name     string
		filter   Filter
		reports  int
		messages int64
	}{
		{"all", Filter{}, 3, 182},
		{"domain example.net", Filter{Domains: []string{"example.net"}}, 1, 7},
		{"domain case and dot", Filter{Domains: []string{"EXAMPLE.NET."}}, 1, 7},
		{"domain example.com includes subdomain", Filter{Domains: []string{"example.com"}}, 2, 175},
		{"subdomain only", Filter{Domains: []string{"mail.example.com"}}, 1, 5},
		{"unknown domain", Filter{Domains: []string{"example.org"}}, 0, 0},
		{"since", Filter{Since: day(2)}, 2, 44},
		{"until", Filter{Until: day(1).Add(12 * time.Hour)}, 1, 138},
		{"window", Filter{Since: day(2), Until: day(3)}, 1, 37},
		{"empty window", Filter{Since: day(20)}, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sum := Summarize(loadAll(t), tt.filter)
			if sum.Reports != tt.reports || sum.Total.Messages != tt.messages {
				t.Errorf("reports=%d messages=%d, want %d/%d", sum.Reports, sum.Total.Messages, tt.reports, tt.messages)
			}
		})
	}
}

func TestSummarizeEdgeCases(t *testing.T) {
	sum := Summarize(nil, Filter{})
	if sum.Reports != 0 || len(sum.Sources) != 0 || sum.Total.FailRate() != 0 {
		t.Errorf("empty summary = %+v", sum)
	}
	noID := &Report{Records: []Record{{SourceIP: "192.0.2.1", Count: 1}}}
	sum = Summarize([]*Report{noID, noID, nil}, Filter{})
	if sum.Reports != 2 || sum.Duplicates != 0 {
		t.Errorf("reports without id must not be deduplicated: %+v", sum)
	}
	if sum.Total.Dispositions["unknown"] != 2 || sum.Orgs[0].Key != "(unknown)" {
		t.Errorf("unknown values not labelled: %+v", sum.Total)
	}
}

func TestResolveNames(t *testing.T) {
	sum := Summarize(loadAll(t), Filter{})
	var mu sync.Mutex
	calls := map[string]int{}
	lookup := func(_ context.Context, addr string) ([]string, error) {
		mu.Lock()
		calls[addr]++
		mu.Unlock()
		if addr == "192.0.2.10" {
			return []string{"mx1.example.com.", ""}, nil
		}
		return nil, errors.New("no PTR")
	}
	sum.ResolveNames(context.Background(), lookup, 3)
	if len(calls) != len(sum.Sources) {
		t.Errorf("lookups = %v", calls)
	}
	for _, g := range sum.Sources {
		if g.Key == "192.0.2.10" {
			if len(g.Names) != 1 || g.Names[0] != "mx1.example.com" {
				t.Errorf("names = %v", g.Names)
			}
		} else if len(g.Names) != 0 {
			t.Errorf("%s: unexpected names %v", g.Key, g.Names)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	Summarize(loadAll(t), Filter{}).ResolveNames(ctx, lookup, 1) // must return promptly
}

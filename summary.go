package dmarcsum

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

// Filter restricts which reports and records are summarised. The zero value
// matches everything.
type Filter struct {
	// Since and Until select reports whose date range overlaps the closed
	// interval [Since, Until]. A zero time leaves that side unbounded.
	Since time.Time
	Until time.Time

	// Domains, if not empty, keeps only records whose header From domain
	// or published policy domain equals one of the entries or is a
	// subdomain of one. Matching is case-insensitive.
	Domains []string
}

// Stats are message counts. Every counter is a number of messages (the sum
// of record counts), not a number of records.
type Stats struct {
	Messages  int64 `json:"messages"`
	DMARCPass int64 `json:"dmarc_pass"`
	DMARCFail int64 `json:"dmarc_fail"`
	DKIMPass  int64 `json:"dkim_aligned_pass"`
	DKIMFail  int64 `json:"dkim_aligned_fail"`
	SPFPass   int64 `json:"spf_aligned_pass"`
	SPFFail   int64 `json:"spf_aligned_fail"`

	// Dispositions counts the applied policy (none, quarantine, reject and,
	// in RFC 9990 reports, pass). Records without a disposition are
	// counted as "unknown".
	Dispositions map[string]int64 `json:"dispositions"`
}

// FailRate is the fraction of messages that failed DMARC, between 0 and 1.
func (s Stats) FailRate() float64 {
	if s.Messages == 0 {
		return 0
	}
	return float64(s.DMARCFail) / float64(s.Messages)
}

func (s *Stats) add(r Record) {
	n := r.Count
	s.Messages += n
	if r.DMARCPass() {
		s.DMARCPass += n
	} else {
		s.DMARCFail += n
	}
	if r.DKIMAligned() {
		s.DKIMPass += n
	} else {
		s.DKIMFail += n
	}
	if r.SPFAligned() {
		s.SPFPass += n
	} else {
		s.SPFFail += n
	}
	d := r.Disposition
	if d == "" {
		d = "unknown"
	}
	if s.Dispositions == nil {
		s.Dispositions = make(map[string]int64)
	}
	s.Dispositions[d] += n
}

// Group is the aggregate for one key (a source IP, a reporting organisation
// or a header From domain).
type Group struct {
	Key string `json:"key"`

	// Names holds reverse DNS names for source IP groups after
	// Summary.ResolveNames; it is otherwise empty.
	Names []string `json:"names,omitempty"`

	Stats
}

// Summary is the result of Summarize.
type Summary struct {
	// Reports is the number of distinct reports that contributed at least
	// one record (or that were empty but matched the date filter when no
	// domain filter is set).
	Reports int `json:"reports"`

	// Duplicates is the number of reports skipped because a report with
	// the same reporting organisation and report ID was already seen.
	Duplicates int `json:"duplicates"`

	// Records is the number of report rows that matched the filter.
	Records int `json:"records"`

	// Begin and End span the date ranges of the included reports.
	Begin time.Time `json:"begin"`
	End   time.Time `json:"end"`

	Total      Stats   `json:"total"`
	Sources    []Group `json:"sources"`
	Orgs       []Group `json:"reporting_orgs"`
	HeaderFrom []Group `json:"header_from"`
}

// Summarize deduplicates reports, applies the filter and aggregates the
// records. Reports are deduplicated by (reporting organisation, report ID):
// receivers sometimes resend a report, and the same report can arrive both
// as an attachment and inside an archive. Reports without a report ID are
// never treated as duplicates.
//
// Groups are ordered by message count, largest first, then by key.
func Summarize(reports []*Report, f Filter) *Summary {
	sum := &Summary{}
	seen := make(map[string]bool)
	sources := make(map[string]*Group)
	orgs := make(map[string]*Group)
	froms := make(map[string]*Group)
	domains := normalizeDomains(f.Domains)

	for _, rep := range reports {
		if rep == nil {
			continue
		}
		if id := rep.Metadata.ReportID; id != "" {
			key := strings.ToLower(rep.Metadata.OrgName) + "\x00" + id
			if seen[key] {
				sum.Duplicates++
				continue
			}
			seen[key] = true
		}
		if !f.matchesDates(rep.Metadata) {
			continue
		}
		matched := 0
		for _, rec := range rep.Records {
			if len(domains) > 0 && !matchDomain(domains, rec.HeaderFrom) && !matchDomain(domains, rep.Policy.Domain) {
				continue
			}
			matched++
			sum.Total.add(rec)
			group(sources, rec.SourceIP).add(rec)
			group(orgs, orgKey(rep.Metadata.OrgName)).add(rec)
			from := rec.HeaderFrom
			if from == "" {
				from = rep.Policy.Domain
			}
			group(froms, from).add(rec)
		}
		if matched == 0 && (len(domains) > 0 || len(rep.Records) > 0) {
			continue
		}
		sum.Reports++
		sum.Records += matched
		if b := rep.Metadata.Begin; !b.IsZero() && (sum.Begin.IsZero() || b.Before(sum.Begin)) {
			sum.Begin = b
		}
		if e := rep.Metadata.End; e.After(sum.End) {
			sum.End = e
		}
	}
	sum.Sources = sortedGroups(sources)
	sum.Orgs = sortedGroups(orgs)
	sum.HeaderFrom = sortedGroups(froms)
	return sum
}

// TopFailing returns up to n source groups with at least one message that
// failed DMARC, ordered by failing message count (largest first). n <= 0
// returns all of them.
func (s *Summary) TopFailing(n int) []Group {
	var out []Group
	for _, g := range s.Sources {
		if g.DMARCFail > 0 {
			out = append(out, g)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].DMARCFail != out[j].DMARCFail {
			return out[i].DMARCFail > out[j].DMARCFail
		}
		return out[i].Key < out[j].Key
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// LookupAddrFunc performs a reverse DNS lookup. (*net.Resolver).LookupAddr
// has this signature.
type LookupAddrFunc func(ctx context.Context, addr string) ([]string, error)

// ResolveNames fills Group.Names for every source group using lookup, with
// at most workers concurrent lookups (workers <= 0 means 8). Failed lookups
// leave Names empty. Callers should bound the total time through ctx.
func (s *Summary) ResolveNames(ctx context.Context, lookup LookupAddrFunc, workers int) {
	if workers <= 0 {
		workers = 8
	}
	idx := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range idx {
				names, err := lookup(ctx, s.Sources[i].Key)
				if err != nil {
					continue
				}
				for _, n := range names {
					if n = strings.TrimSuffix(n, "."); n != "" {
						s.Sources[i].Names = append(s.Sources[i].Names, n)
					}
				}
			}
		}()
	}
feed:
	for i := range s.Sources {
		if s.Sources[i].Key == "" {
			continue
		}
		select {
		case idx <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(idx)
	wg.Wait()
}

func (f Filter) matchesDates(m Metadata) bool {
	if !f.Since.IsZero() && !m.End.IsZero() && m.End.Before(f.Since) {
		return false
	}
	if !f.Until.IsZero() && !m.Begin.IsZero() && m.Begin.After(f.Until) {
		return false
	}
	return true
}

func normalizeDomains(in []string) []string {
	var out []string
	for _, d := range in {
		if d = domain(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

func matchDomain(filters []string, d string) bool {
	if d == "" {
		return false
	}
	for _, f := range filters {
		if d == f || strings.HasSuffix(d, "."+f) {
			return true
		}
	}
	return false
}

func orgKey(name string) string {
	if name == "" {
		return "(unknown)"
	}
	return name
}

func group(m map[string]*Group, key string) *Stats {
	g, ok := m[key]
	if !ok {
		g = &Group{Key: key}
		m[key] = g
	}
	return &g.Stats
}

func sortedGroups(m map[string]*Group) []Group {
	out := make([]Group, 0, len(m))
	for _, g := range m {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Messages != out[j].Messages {
			return out[i].Messages > out[j].Messages
		}
		return out[i].Key < out[j].Key
	})
	return out
}

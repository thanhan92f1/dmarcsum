package dmarcsum

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "reports", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseRFC7489(t *testing.T) {
	rep, err := Parse(strings.NewReader(string(readTestdata(t, "rfc7489.xml"))), 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := rep.Metadata.OrgName, "Mail Receiver Example"; got != want {
		t.Errorf("org = %q, want %q", got, want)
	}
	if got, want := rep.Metadata.ReportID, "rpt-0001"; got != want {
		t.Errorf("report id = %q, want %q", got, want)
	}
	if got, want := rep.Metadata.Begin, time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("begin = %v, want %v", got, want)
	}
	if got, want := rep.Policy.P, "quarantine"; got != want {
		t.Errorf("p = %q, want %q", got, want)
	}
	if len(rep.Records) != 3 {
		t.Fatalf("got %d records, want 3", len(rep.Records))
	}
	r := rep.Records[2]
	if r.HeaderFrom != "example.com" {
		t.Errorf("header_from not normalised: %q", r.HeaderFrom)
	}
	if !r.DMARCPass() || r.DKIMAligned() || !r.SPFAligned() {
		t.Errorf("unexpected alignment for record 3: %+v", r)
	}
	if len(r.Reasons) != 1 || r.Reasons[0].Type != "forwarded" || r.Reasons[0].Comment != "list.example.org" {
		t.Errorf("reasons = %+v", r.Reasons)
	}
	if len(r.AuthDKIM) != 1 || r.AuthDKIM[0].Selector != "s1" || r.AuthDKIM[0].Result != "fail" {
		t.Errorf("auth dkim = %+v", r.AuthDKIM)
	}
}

func TestParseDMARCbis(t *testing.T) {
	rep, err := Parse(strings.NewReader(string(readTestdata(t, "dmarcbis.xml"))), 0)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Version != "1.0" {
		t.Errorf("version = %q", rep.Version)
	}
	if rep.Metadata.Generator != "synthetic-generator 1.0" {
		t.Errorf("generator = %q", rep.Metadata.Generator)
	}
	p := rep.Policy
	if p.NP != "reject" || p.Testing != "n" || p.DiscoveryMethod != "treewalk" || p.ADKIM != "s" {
		t.Errorf("policy = %+v", p)
	}
	if len(rep.Records) != 3 {
		t.Fatalf("got %d records, want 3", len(rep.Records))
	}
	first := rep.Records[0]
	if first.Disposition != "pass" || first.EnvelopeFrom != "bounce.example.com" || first.EnvelopeTo != "example.org" {
		t.Errorf("record 1 = %+v", first)
	}
	if first.AuthSPF[0].Scope != "mfrom" || first.AuthDKIM[0].HumanResult != "good signature" {
		t.Errorf("auth results = %+v %+v", first.AuthSPF, first.AuthDKIM)
	}
	if rep.Records[2].SourceIP != "2001:db8::25" {
		t.Errorf("ipv6 source = %q", rep.Records[2].SourceIP)
	}
}

func TestParseCases(t *testing.T) {
	const minimal = `<feedback><report_metadata><org_name>o</org_name><report_id>1</report_id>` +
		`<date_range><begin>0</begin><end>1</end></date_range></report_metadata>` +
		`<policy_published><domain>example.com</domain></policy_published>%s</feedback>`
	rec := func(count string) string {
		return `<record><row><source_ip>192.0.2.1</source_ip><count>` + count +
			`</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim>` +
			`<spf>fail</spf></policy_evaluated></row><identifiers><header_from>example.com` +
			`</header_from></identifiers></record>`
	}
	tests := []struct {
		name    string
		input   string
		limit   int64
		records int
		count   int64
		wantErr error
		errText string
	}{
		{name: "no records", input: strings.Replace(minimal, "%s", "", 1)},
		{name: "one record", input: strings.Replace(minimal, "%s", rec("4"), 1), records: 1, count: 4},
		{name: "whitespace count", input: strings.Replace(minimal, "%s", rec("\n 12 \t"), 1), records: 1, count: 12},
		{name: "bom", input: "\xef\xbb\xbf" + strings.Replace(minimal, "%s", rec("1"), 1), records: 1, count: 1},
		{name: "negative count", input: strings.Replace(minimal, "%s", rec("-1"), 1), errText: "invalid count"},
		{name: "non numeric count", input: strings.Replace(minimal, "%s", rec("many"), 1), errText: "invalid count"},
		{name: "missing count", input: strings.Replace(minimal, "%s", rec(""), 1), errText: "missing count"},
		{name: "wrong root", input: `<html><body/></html>`, wantErr: ErrNotReport},
		{name: "truncated", input: `<feedback><report_metadata>`, errText: "decoding report XML"},
		{name: "empty", input: ``, errText: "decoding report XML"},
		{name: "bad timestamp", input: strings.Replace(strings.Replace(minimal, "<begin>0</begin>", "<begin>yesterday</begin>", 1), "%s", "", 1), errText: "invalid timestamp"},
		{name: "too large", input: strings.Replace(minimal, "%s", rec("1"), 1), limit: 64, wantErr: ErrTooLarge},
		{
			name:    "latin1",
			input:   `<?xml version="1.0" encoding="ISO-8859-1"?>` + strings.Replace(strings.Replace(minimal, "<org_name>o</org_name>", "<org_name>Caf\xe9</org_name>", 1), "%s", "", 1),
			records: 0,
		},
		{name: "unknown charset", input: `<?xml version="1.0" encoding="EBCDIC"?><feedback/>`, errText: "unsupported XML encoding"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep, err := Parse(strings.NewReader(tt.input), tt.limit)
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			case tt.errText != "":
				if err == nil || !strings.Contains(err.Error(), tt.errText) {
					t.Fatalf("err = %v, want containing %q", err, tt.errText)
				}
				return
			case err != nil:
				t.Fatalf("unexpected error: %v", err)
			}
			if len(rep.Records) != tt.records {
				t.Fatalf("records = %d, want %d", len(rep.Records), tt.records)
			}
			if tt.records > 0 && rep.Records[0].Count != tt.count {
				t.Errorf("count = %d, want %d", rep.Records[0].Count, tt.count)
			}
			if tt.name == "latin1" && rep.Metadata.OrgName != "Café" {
				t.Errorf("org = %q, want Café", rep.Metadata.OrgName)
			}
		})
	}
}

func readFile(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join("testdata", "reports", name))
}

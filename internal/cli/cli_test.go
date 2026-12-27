package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var reportsDir = filepath.Join("..", "..", "testdata", "reports")

func run(t *testing.T, stdin []byte, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), args, bytes.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestTableOutput(t *testing.T) {
	code, out, stderr := run(t, nil, reportsDir)
	if code != ExitOK {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	for _, want := range []string{
		"Period:",
		"2025-12-01 00:00 to 2025-12-10 23:59 UTC",
		"Messages:      182",
		"DMARC:         153 pass, 29 fail (15.9% fail)",
		"Disposition:   none 125, pass 30, quarantine 15, reject 12",
		"Top failing sources",
		"198.51.100.7",
		"Reporting organisations",
		"Mail Receiver Example",
		"Header From domains",
		"mail.example.com",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table output lacks %q:\n%s", want, out)
		}
	}
}

func TestJSONOutput(t *testing.T) {
	code, out, stderr := run(t, nil, "--format", "json", "--top", "2", reportsDir)
	if code != ExitOK {
		t.Fatalf("exit %d, stderr: %s", code, stderr)
	}
	type group struct {
		Key       string `json:"key"`
		DMARCFail int64  `json:"dmarc_fail"`
	}
	type total struct {
		Messages     int64            `json:"messages"`
		Dispositions map[string]int64 `json:"dispositions"`
	}
	var doc struct {
		Generator  string            `json:"generator"`
		Reports    int               `json:"reports"`
		FailRate   float64           `json:"dmarc_fail_rate"`
		TopFailing []group           `json:"top_failing"`
		Total      total             `json:"total"`
		Sources    []json.RawMessage `json:"sources"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if doc.Reports != 3 || doc.Total.Messages != 182 || len(doc.Sources) != 5 {
		t.Errorf("unexpected document: %+v", doc)
	}
	if len(doc.TopFailing) != 2 || doc.TopFailing[0].Key != "198.51.100.7" || doc.TopFailing[0].DMARCFail != 20 {
		t.Errorf("top_failing = %+v", doc.TopFailing)
	}
	if doc.Total.Dispositions["reject"] != 12 || !strings.HasPrefix(doc.Generator, "dmarcsum ") {
		t.Errorf("total = %+v generator = %q", doc.Total, doc.Generator)
	}
}

func TestJSONEmpty(t *testing.T) {
	code, out, stderr := run(t, nil, "-f", "json", "--domain", "example.org", reportsDir)
	if code != ExitOK || !strings.Contains(stderr, "no reports matched") {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	for _, want := range []string{`"sources": []`, `"top_failing": []`, `"dispositions": {}`} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %s:\n%s", want, out)
		}
	}
}

func TestCSVOutput(t *testing.T) {
	code, out, _ := run(t, nil, "--format=csv", reportsDir)
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	// header + total + 5 sources + 2 orgs + 3 header_from
	if len(rows) != 12 {
		t.Fatalf("got %d rows:\n%s", len(rows), out)
	}
	if strings.Join(rows[0][:4], ",") != "section,key,names,messages" {
		t.Errorf("header = %v", rows[0])
	}
	if strings.Join(rows[1], ",") != "total,,,182,153,29,0.1593,150,32,153,29,125,15,12,30" {
		t.Errorf("total row = %v", rows[1])
	}
	if rows[2][0] != "source_ip" || rows[2][1] != "192.0.2.10" {
		t.Errorf("first source row = %v", rows[2])
	}
}

func TestCSVInjection(t *testing.T) {
	if got := csvSafe("=HYPERLINK(1)"); got != "'=HYPERLINK(1)" {
		t.Errorf("csvSafe = %q", got)
	}
	if got := csvSafe("example.com"); got != "example.com" {
		t.Errorf("csvSafe = %q", got)
	}
	if got := sanitize("evil\x1b[31m\tname"); got != "evil?[31m?name" {
		t.Errorf("sanitize = %q", got)
	}
}

func TestFailOn(t *testing.T) {
	tests := []struct {
		threshold string
		want      int
	}{
		{"30", ExitOK},
		{"29", ExitOK},
		{"28", ExitThreshold},
		{"0", ExitThreshold},
		{"16%", ExitOK},
		{"15.9%", ExitThreshold},
		{"0%", ExitThreshold},
		{"100%", ExitOK},
	}
	for _, tt := range tests {
		t.Run(tt.threshold, func(t *testing.T) {
			code, _, stderr := run(t, nil, "--fail-on", tt.threshold, reportsDir)
			if code != tt.want {
				t.Errorf("exit %d, want %d (stderr %q)", code, tt.want, stderr)
			}
			if tt.want == ExitThreshold && !strings.Contains(stderr, "threshold exceeded") {
				t.Errorf("stderr = %q", stderr)
			}
		})
	}
}

func TestFlagsAfterPaths(t *testing.T) {
	code, out, _ := run(t, nil, reportsDir, "--domain", "example.net", "-f", "json")
	if code != ExitOK || !strings.Contains(out, `"reports": 1`) {
		t.Fatalf("exit %d out %s", code, out)
	}
}

func TestStdinAndFilters(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(reportsDir, "dmarcbis.xml"))
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, gz.Bytes(), "-f", "json", "--since", "2025-12-02", "--until", "2025-12-02", "-")
	if code != ExitOK || !strings.Contains(out, `"messages": 37`) {
		t.Fatalf("exit %d out %s", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no input", nil, "no input"},
		{"bad format", []string{"-f", "xml", reportsDir}, "unknown format"},
		{"bad date", []string{"--since", "yesterday", reportsDir}, "invalid date"},
		{"reversed dates", []string{"--since", "2025-12-05", "--until", "2025-12-01", reportsDir}, "before --since"},
		{"bad threshold", []string{"--fail-on", "lots", reportsDir}, "invalid count"},
		{"bad percentage", []string{"--fail-on", "150%", reportsDir}, "invalid percentage"},
		{"negative top", []string{"--top", "-1", reportsDir}, "must not be negative"},
		{"unknown flag", []string{"--nope", reportsDir}, "flag provided but not defined"},
		{"missing path", []string{filepath.Join(reportsDir, "missing.xml")}, "missing.xml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := run(t, nil, tt.args...)
			if code != ExitError || !strings.Contains(stderr, tt.want) {
				t.Errorf("exit %d stderr %q, want exit 2 and %q", code, stderr, tt.want)
			}
		})
	}
}

func TestWarningsAndStrict(t *testing.T) {
	dir := t.TempDir()
	good, err := os.ReadFile(filepath.Join(reportsDir, "rfc7489.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "good.xml"), good, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.xml"), []byte("<feedback><record>"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, _, stderr := run(t, nil, dir)
	if code != ExitOK || !strings.Contains(stderr, "warning:") || !strings.Contains(stderr, "broken.xml") {
		t.Errorf("default: exit %d stderr %q", code, stderr)
	}
	code, _, stderr = run(t, nil, "-q", dir)
	if code != ExitOK || stderr != "" {
		t.Errorf("quiet: exit %d stderr %q", code, stderr)
	}
	code, _, _ = run(t, nil, "--strict", dir)
	if code != ExitError {
		t.Errorf("strict: exit %d, want 2", code)
	}
	code, _, stderr = run(t, nil, filepath.Join(dir, "broken.xml"))
	if code != ExitError || !strings.Contains(stderr, "no report could be read") {
		t.Errorf("only broken: exit %d stderr %q", code, stderr)
	}
}

func TestResolve(t *testing.T) {
	old := lookupAddr
	defer func() { lookupAddr = old }()
	lookupAddr = func(_ context.Context, addr string) ([]string, error) {
		if addr == "198.51.100.7" {
			return []string{"bad.example.org."}, nil
		}
		return nil, errors.New("nxdomain")
	}
	code, out, _ := run(t, nil, "--resolve", reportsDir)
	if code != ExitOK || !strings.Contains(out, "bad.example.org") {
		t.Fatalf("exit %d out %s", code, out)
	}
	// Without --resolve the resolver must not be called.
	lookupAddr = func(context.Context, string) ([]string, error) {
		t.Error("resolver called without --resolve")
		return nil, nil
	}
	run(t, nil, reportsDir)
}

func TestHelpAndVersion(t *testing.T) {
	code, _, stderr := run(t, nil, "-h")
	if code != ExitOK || !strings.Contains(stderr, "Usage: dmarcsum") {
		t.Errorf("help: exit %d stderr %q", code, stderr)
	}
	code, out, _ := run(t, nil, "--version")
	if code != ExitOK || !strings.HasPrefix(out, "dmarcsum ") {
		t.Errorf("version: exit %d out %q", code, out)
	}
}

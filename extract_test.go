package dmarcsum

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zipBytes(t *testing.T, files map[string][]byte, order ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range order {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// email builds a multipart/mixed message with a text body and one base64
// attachment per entry of attachments (file name -> content).
func email(attachments ...[2]string) []byte {
	var b strings.Builder
	b.WriteString("From: noreply-dmarc@example.net\r\n")
	b.WriteString("To: dmarc@example.com\r\n")
	b.WriteString("Subject: Report domain: example.com\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n")
	b.WriteString("--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
	b.WriteString("This is an aggregate report.\r\n")
	for _, a := range attachments {
		enc := base64.StdEncoding.EncodeToString([]byte(a[1]))
		fmt.Fprintf(&b, "--b1\r\nContent-Type: application/gzip; name=%q\r\n", a[0])
		fmt.Fprintf(&b, "Content-Disposition: attachment; filename=%q\r\n", a[0])
		b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		for len(enc) > 76 {
			b.WriteString(enc[:76] + "\r\n")
			enc = enc[76:]
		}
		b.WriteString(enc + "\r\n")
	}
	b.WriteString("--b1--\r\n")
	return []byte(b.String())
}

func reportIDs(srcs []Source) []string {
	ids := make([]string, 0, len(srcs))
	for _, s := range srcs {
		ids = append(ids, s.Report.Metadata.ReportID)
	}
	return ids
}

func TestExtractFormats(t *testing.T) {
	a := readTestdata(t, "rfc7489.xml")
	b := readTestdata(t, "dmarcbis.xml")
	gz := gzipBytes(t, a)

	tests := []struct {
		name string
		data []byte
		want []string
	}{
		{"xml", a, []string{"rpt-0001"}},
		{"gzip", gz, []string{"rpt-0001"}},
		{"zip", zipBytes(t, map[string][]byte{"a.xml": a, "dir/b.xml": b}, "a.xml", "dir/b.xml"), []string{"rpt-0001", "bis-42"}},
		{"zip of gzip", zipBytes(t, map[string][]byte{"a.xml.gz": gz}, "a.xml.gz"), []string{"rpt-0001"}},
		{"eml", email([2]string{"report.xml.gz", string(gz)}), []string{"rpt-0001"}},
		{"eml two attachments", email([2]string{"a.xml.gz", string(gz)}, [2]string{"b.xml", string(b)}), []string{"rpt-0001", "bis-42"}},
		{
			"mbox",
			[]byte("From MAILER-DAEMON Mon Dec  1 00:00:00 2025\n" + string(email([2]string{"a.xml.gz", string(gz)})) +
				"\nFrom MAILER-DAEMON Tue Dec  2 00:00:00 2025\n" + string(email([2]string{"b.xml", string(b)}))),
			[]string{"rpt-0001", "bis-42"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srcs, err := Extract(tt.name, tt.data, Limits{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got := strings.Join(reportIDs(srcs), ",")
			if want := strings.Join(tt.want, ","); got != want {
				t.Fatalf("reports = %s, want %s", got, want)
			}
		})
	}
}

func TestExtractOriginNames(t *testing.T) {
	gz := gzipBytes(t, readTestdata(t, "rfc7489.xml"))
	data := zipBytes(t, map[string][]byte{"inner.xml.gz": gz}, "inner.xml.gz")
	srcs, err := Extract("outer.zip", data, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(srcs) != 1 || srcs[0].Origin != "outer.zip: inner.xml.gz" {
		t.Fatalf("origin = %+v", srcs)
	}
}

func TestExtractLimits(t *testing.T) {
	zeros := bytes.Repeat([]byte{0}, 2<<20)
	bomb := gzipBytes(t, zeros)
	if len(bomb) > 64<<10 {
		t.Fatalf("test bomb unexpectedly large: %d", len(bomb))
	}
	a := readTestdata(t, "rfc7489.xml")

	many := map[string][]byte{}
	var names []string
	for i := 0; i < 5; i++ {
		n := fmt.Sprintf("r%d.xml", i)
		many[n] = a
		names = append(names, n)
	}

	nested := a
	for i := 0; i < 6; i++ {
		nested = gzipBytes(t, nested)
	}

	tests := []struct {
		name    string
		data    []byte
		lim     Limits
		reports int
		errText string
		wantErr error
	}{
		{name: "gzip bomb", data: bomb, lim: Limits{MaxXMLBytes: 1 << 20}, wantErr: ErrTooLarge},
		{name: "zip bomb member", data: zipBytes(t, map[string][]byte{"z": zeros}, "z"), lim: Limits{MaxXMLBytes: 1 << 20}, wantErr: ErrTooLarge},
		{name: "total budget", data: zipBytes(t, many, names...), lim: Limits{MaxTotalBytes: int64(len(a)) * 2}, reports: 2, wantErr: ErrTooLarge},
		{name: "too many entries", data: zipBytes(t, many, names...), lim: Limits{MaxEntries: 3}, reports: 3, errText: "more than 3 archive members"},
		{name: "input too large", data: a, lim: Limits{MaxInputBytes: 100}, wantErr: ErrTooLarge},
		{name: "too deep", data: nested, lim: Limits{MaxDepth: 3}, errText: "nested deeper than 3"},
		{name: "deep but allowed", data: nested, lim: Limits{MaxDepth: 6}, reports: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srcs, err := Extract(tt.name, tt.data, tt.lim)
			if len(srcs) != tt.reports {
				t.Errorf("reports = %d, want %d (err %v)", len(srcs), tt.reports, err)
			}
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("err = %v, want %v", err, tt.wantErr)
				}
			case tt.errText != "":
				if err == nil || !strings.Contains(err.Error(), tt.errText) {
					t.Errorf("err = %v, want containing %q", err, tt.errText)
				}
			case err != nil:
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestExtractPartialFailure(t *testing.T) {
	a := readTestdata(t, "rfc7489.xml")
	data := zipBytes(t, map[string][]byte{"bad.xml": []byte("<feedback><oops"), "good.xml": a}, "bad.xml", "good.xml")
	srcs, err := Extract("mixed.zip", data, Limits{})
	if len(srcs) != 1 {
		t.Fatalf("reports = %d, want 1", len(srcs))
	}
	var ee *ExtractError
	if !errors.As(err, &ee) || ee.Origin != "mixed.zip: bad.xml" {
		t.Fatalf("err = %v, want ExtractError for mixed.zip: bad.xml", err)
	}
}

func TestExtractUnrecognised(t *testing.T) {
	_, err := Extract("notes.txt", []byte("just some text\n"), Limits{})
	if err == nil || !strings.Contains(err.Error(), "unrecognised format") {
		t.Fatalf("err = %v", err)
	}
}

func TestExtractMessageWithoutReport(t *testing.T) {
	_, err := Extract("empty.eml", email(), Limits{})
	if err == nil || !strings.Contains(err.Error(), "no DMARC report attachment") {
		t.Fatalf("err = %v", err)
	}
}

func TestExtractSinglePartMessage(t *testing.T) {
	gz := gzipBytes(t, readTestdata(t, "dmarcbis.xml"))
	msg := "From: reports@example.org\r\nSubject: Report\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: application/gzip\r\nContent-Disposition: attachment; filename=\"r.xml.gz\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(gz) + "\r\n"
	srcs, err := Extract("single.eml", []byte(msg), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(srcs) != 1 || srcs[0].Report.Metadata.ReportID != "bis-42" {
		t.Fatalf("got %v", reportIDs(srcs))
	}
}

func TestExtractFileDirectory(t *testing.T) {
	dir := t.TempDir()
	a := readTestdata(t, "rfc7489.xml")
	write := func(name string, data []byte) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("2025/12/a.xml.gz", gzipBytes(t, a))
	write("b.xml", readTestdata(t, "dmarcbis.xml"))
	write(".hidden/c.xml", readTestdata(t, "example-net.xml"))
	write(".DS_Store", []byte{0, 0, 0, 1})

	srcs, err := ExtractFile(dir, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(reportIDs(srcs), ","); got != "rpt-0001,bis-42" {
		t.Fatalf("reports = %s", got)
	}

	if _, err := ExtractFile(filepath.Join(dir, "missing"), Limits{}); err == nil {
		t.Fatal("expected error for missing path")
	}
}

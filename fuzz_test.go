package dmarcsum

import (
	"bytes"
	"testing"
)

func addSeeds(f *testing.F) {
	for _, name := range []string{"rfc7489.xml", "dmarcbis.xml", "example-net.xml"} {
		data, err := readFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(`<feedback/>`))
	f.Add([]byte(`<feedback><record><row><count>1</count></row></record></feedback>`))
	f.Add([]byte(`<?xml version="1.0" encoding="latin1"?><feedback><report_metadata><org_name>` + "\xe9" + `</org_name></report_metadata></feedback>`))
	f.Add([]byte("\xef\xbb\xbf<feedback><report_metadata><date_range><begin>99999999999999</begin></date_range></report_metadata></feedback>"))
}

// FuzzParse checks that Parse never panics and that successfully parsed
// reports satisfy the invariants the summariser relies on.
func FuzzParse(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		rep, err := Parse(bytes.NewReader(data), 1<<20)
		if err != nil {
			return
		}
		for _, r := range rep.Records {
			if r.Count < 0 {
				t.Fatalf("negative count %d", r.Count)
			}
		}
		sum := Summarize([]*Report{rep}, Filter{})
		if sum.Total.DMARCPass+sum.Total.DMARCFail != sum.Total.Messages {
			t.Fatalf("pass+fail != messages: %+v", sum.Total)
		}
	})
}

// FuzzExtract feeds arbitrary bytes through format detection and every
// container decoder with tight limits.
func FuzzExtract(f *testing.F) {
	addSeeds(f)
	f.Add([]byte("From MAILER-DAEMON\nSubject: x\n\nbody\n"))
	f.Add([]byte("Content-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: application/zip\n\nPK\x03\x04\n--x--\n"))
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00})
	f.Add([]byte("PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	lim := Limits{MaxInputBytes: 1 << 20, MaxXMLBytes: 1 << 20, MaxTotalBytes: 4 << 20, MaxEntries: 50, MaxDepth: 4}
	f.Fuzz(func(t *testing.T, data []byte) {
		srcs, _ := Extract("fuzz", data, lim)
		for _, s := range srcs {
			if s.Report == nil {
				t.Fatal("nil report in result")
			}
		}
	})
}

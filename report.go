package dmarcsum

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Report is one DMARC aggregate feedback report.
type Report struct {
	// Version is the optional <version> element (for example "1.0" in RFC
	// 9990 reports). It is empty for most RFC 7489 reports.
	Version  string          `json:"version,omitempty"`
	Metadata Metadata        `json:"report_metadata"`
	Policy   PolicyPublished `json:"policy_published"`
	Records  []Record        `json:"records"`
}

// Metadata describes the reporter and the reporting period.
type Metadata struct {
	OrgName          string    `json:"org_name"`
	Email            string    `json:"email,omitempty"`
	ExtraContactInfo string    `json:"extra_contact_info,omitempty"`
	ReportID         string    `json:"report_id"`
	Begin            time.Time `json:"begin"`
	End              time.Time `json:"end"`
	Errors           []string  `json:"errors,omitempty"`
	Generator        string    `json:"generator,omitempty"`
}

// PolicyPublished is the DMARC policy the receiver discovered for the domain.
type PolicyPublished struct {
	Domain          string `json:"domain"`
	ADKIM           string `json:"adkim,omitempty"`
	ASPF            string `json:"aspf,omitempty"`
	P               string `json:"p,omitempty"`
	SP              string `json:"sp,omitempty"`
	NP              string `json:"np,omitempty"`
	Pct             string `json:"pct,omitempty"`
	FO              string `json:"fo,omitempty"`
	Testing         string `json:"testing,omitempty"`
	DiscoveryMethod string `json:"discovery_method,omitempty"`
}

// Record is one row of the report: a group of messages from one source IP
// that received the same evaluation.
type Record struct {
	SourceIP     string       `json:"source_ip"`
	Count        int64        `json:"count"`
	Disposition  string       `json:"disposition"`
	DKIM         string       `json:"dkim"`
	SPF          string       `json:"spf"`
	Reasons      []Reason     `json:"reasons,omitempty"`
	HeaderFrom   string       `json:"header_from"`
	EnvelopeFrom string       `json:"envelope_from,omitempty"`
	EnvelopeTo   string       `json:"envelope_to,omitempty"`
	AuthDKIM     []AuthResult `json:"auth_dkim,omitempty"`
	AuthSPF      []AuthResult `json:"auth_spf,omitempty"`
}

// Reason is a policy override reason (policy_evaluated/reason).
type Reason struct {
	Type    string `json:"type"`
	Comment string `json:"comment,omitempty"`
}

// AuthResult is a raw (unaligned) DKIM or SPF result from auth_results.
// Selector is only set for DKIM and Scope only for SPF.
type AuthResult struct {
	Domain      string `json:"domain"`
	Selector    string `json:"selector,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Result      string `json:"result"`
	HumanResult string `json:"human_result,omitempty"`
}

// DKIMAligned reports whether the DMARC-aligned DKIM result was "pass".
func (r Record) DKIMAligned() bool { return r.DKIM == "pass" }

// SPFAligned reports whether the DMARC-aligned SPF result was "pass".
func (r Record) SPFAligned() bool { return r.SPF == "pass" }

// DMARCPass reports whether the messages passed DMARC, which requires an
// aligned pass of DKIM or SPF.
func (r Record) DMARCPass() bool { return r.DKIMAligned() || r.SPFAligned() }

// ErrTooLarge is returned (wrapped) when input exceeds a configured limit.
var ErrTooLarge = errors.New("input exceeds size limit")

// ErrNotReport is returned (wrapped) when an XML document is not a DMARC
// aggregate report.
var ErrNotReport = errors.New("not a DMARC aggregate report")

// The raw* types mirror the XML structure. Every leaf is read as a string so
// that sloppy reports (stray whitespace, empty elements) can be normalised
// instead of failing inside encoding/xml. Element names are matched without
// namespace, which accepts both the unqualified RFC 7489 documents and the
// urn:ietf:params:xml:ns:dmarc-2.0 namespace of RFC 9990.
type rawFeedback struct {
	XMLName  xml.Name    `xml:"feedback"`
	Version  string      `xml:"version"`
	Metadata rawMetadata `xml:"report_metadata"`
	Policy   rawPolicy   `xml:"policy_published"`
	Records  []rawRecord `xml:"record"`
}

type rawMetadata struct {
	OrgName          string   `xml:"org_name"`
	Email            string   `xml:"email"`
	ExtraContactInfo string   `xml:"extra_contact_info"`
	ReportID         string   `xml:"report_id"`
	Begin            string   `xml:"date_range>begin"`
	End              string   `xml:"date_range>end"`
	Errors           []string `xml:"error"`
	Generator        string   `xml:"generator"`
}

type rawPolicy struct {
	Domain          string `xml:"domain"`
	ADKIM           string `xml:"adkim"`
	ASPF            string `xml:"aspf"`
	P               string `xml:"p"`
	SP              string `xml:"sp"`
	NP              string `xml:"np"`
	Pct             string `xml:"pct"`
	FO              string `xml:"fo"`
	Testing         string `xml:"testing"`
	DiscoveryMethod string `xml:"discovery_method"`
}

type rawRecord struct {
	SourceIP     string      `xml:"row>source_ip"`
	Count        string      `xml:"row>count"`
	Disposition  string      `xml:"row>policy_evaluated>disposition"`
	DKIM         string      `xml:"row>policy_evaluated>dkim"`
	SPF          string      `xml:"row>policy_evaluated>spf"`
	Reasons      []rawReason `xml:"row>policy_evaluated>reason"`
	HeaderFrom   string      `xml:"identifiers>header_from"`
	EnvelopeFrom string      `xml:"identifiers>envelope_from"`
	EnvelopeTo   string      `xml:"identifiers>envelope_to"`
	AuthDKIM     []rawAuth   `xml:"auth_results>dkim"`
	AuthSPF      []rawAuth   `xml:"auth_results>spf"`
}

type rawReason struct {
	Type    string `xml:"type"`
	Comment string `xml:"comment"`
}

type rawAuth struct {
	Domain      string `xml:"domain"`
	Selector    string `xml:"selector"`
	Scope       string `xml:"scope"`
	Result      string `xml:"result"`
	HumanResult string `xml:"human_result"`
}

// Parse decodes a single aggregate report document. At most maxBytes bytes
// are read from r; if the document is larger an error wrapping ErrTooLarge
// is returned. maxBytes <= 0 means DefaultLimits().MaxXMLBytes.
//
// Parse accepts UTF-8, US-ASCII and ISO-8859-1/Windows-1252 encoded
// documents. External entities and DTDs are never resolved (encoding/xml does
// not support them), so XML entity expansion attacks do not apply.
func Parse(r io.Reader, maxBytes int64) (*Report, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultLimits().MaxXMLBytes
	}
	data, err := readLimited(r, maxBytes)
	if err != nil {
		return nil, err
	}
	return parseBytes(data)
}

func parseBytes(data []byte) (*Report, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.CharsetReader = charsetReader
	var raw rawFeedback
	if err := dec.Decode(&raw); err != nil {
		var se xml.UnmarshalError
		if errors.As(err, &se) && strings.Contains(string(se), "expected element type <feedback>") {
			return nil, fmt.Errorf("%w: %s", ErrNotReport, se)
		}
		return nil, fmt.Errorf("decoding report XML: %w", err)
	}
	return raw.normalize()
}

func (raw *rawFeedback) normalize() (*Report, error) {
	rep := &Report{
		Version: clean(raw.Version),
		Metadata: Metadata{
			OrgName:          clean(raw.Metadata.OrgName),
			Email:            clean(raw.Metadata.Email),
			ExtraContactInfo: clean(raw.Metadata.ExtraContactInfo),
			ReportID:         clean(raw.Metadata.ReportID),
			Generator:        clean(raw.Metadata.Generator),
		},
		Policy: PolicyPublished{
			Domain:          domain(raw.Policy.Domain),
			ADKIM:           lower(raw.Policy.ADKIM),
			ASPF:            lower(raw.Policy.ASPF),
			P:               lower(raw.Policy.P),
			SP:              lower(raw.Policy.SP),
			NP:              lower(raw.Policy.NP),
			Pct:             clean(raw.Policy.Pct),
			FO:              clean(raw.Policy.FO),
			Testing:         lower(raw.Policy.Testing),
			DiscoveryMethod: lower(raw.Policy.DiscoveryMethod),
		},
	}
	for _, e := range raw.Metadata.Errors {
		if e = clean(e); e != "" {
			rep.Metadata.Errors = append(rep.Metadata.Errors, e)
		}
	}
	var err error
	if rep.Metadata.Begin, err = unixTime(raw.Metadata.Begin); err != nil {
		return nil, fmt.Errorf("date_range/begin: %w", err)
	}
	if rep.Metadata.End, err = unixTime(raw.Metadata.End); err != nil {
		return nil, fmt.Errorf("date_range/end: %w", err)
	}
	rep.Records = make([]Record, 0, len(raw.Records))
	for i, rr := range raw.Records {
		rec, err := rr.normalize()
		if err != nil {
			return nil, fmt.Errorf("record %d: %w", i+1, err)
		}
		rep.Records = append(rep.Records, rec)
	}
	return rep, nil
}

func (rr rawRecord) normalize() (Record, error) {
	rec := Record{
		SourceIP:     clean(rr.SourceIP),
		Disposition:  lower(rr.Disposition),
		DKIM:         lower(rr.DKIM),
		SPF:          lower(rr.SPF),
		HeaderFrom:   domain(rr.HeaderFrom),
		EnvelopeFrom: domain(rr.EnvelopeFrom),
		EnvelopeTo:   domain(rr.EnvelopeTo),
	}
	countText := clean(rr.Count)
	if countText == "" {
		return rec, errors.New("missing count")
	}
	n, err := strconv.ParseInt(countText, 10, 64)
	if err != nil || n < 0 {
		return rec, fmt.Errorf("invalid count %q", countText)
	}
	rec.Count = n
	for _, r := range rr.Reasons {
		rec.Reasons = append(rec.Reasons, Reason{Type: lower(r.Type), Comment: clean(r.Comment)})
	}
	for _, a := range rr.AuthDKIM {
		rec.AuthDKIM = append(rec.AuthDKIM, AuthResult{
			Domain:      domain(a.Domain),
			Selector:    clean(a.Selector),
			Result:      lower(a.Result),
			HumanResult: clean(a.HumanResult),
		})
	}
	for _, a := range rr.AuthSPF {
		rec.AuthSPF = append(rec.AuthSPF, AuthResult{
			Domain:      domain(a.Domain),
			Scope:       lower(a.Scope),
			Result:      lower(a.Result),
			HumanResult: clean(a.HumanResult),
		})
	}
	return rec, nil
}

func clean(s string) string { return strings.TrimSpace(s) }

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// domain lower-cases a domain name and strips a trailing root dot.
func domain(s string) string { return strings.TrimSuffix(lower(s), ".") }

func unixTime(s string) (time.Time, error) {
	s = clean(s)
	if s == "" {
		return time.Time{}, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid timestamp %q", s)
	}
	// Reject values that cannot be represented sensibly (year > 9999).
	if n < 0 || n > 253402300799 {
		return time.Time{}, fmt.Errorf("timestamp %d out of range", n)
	}
	return time.Unix(n, 0).UTC(), nil
}

// charsetReader supports the encodings seen in practice in aggregate reports.
// Windows-1252 is decoded as ISO-8859-1; the two only differ in the 0x80-0x9F
// range, which does not occur in the machine-generated fields we read.
func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "utf-8", "utf8", "us-ascii", "ascii":
		return input, nil
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1", "windows-1252", "cp1252":
		return &latin1Reader{r: input}, nil
	}
	return nil, fmt.Errorf("unsupported XML encoding %q", charset)
}

// latin1Reader converts ISO-8859-1 bytes to UTF-8.
type latin1Reader struct {
	r   io.Reader
	buf []byte // pending UTF-8 output
}

func (l *latin1Reader) Read(p []byte) (int, error) {
	if len(l.buf) == 0 {
		in := make([]byte, (len(p)+1)/2)
		n, err := l.r.Read(in)
		for _, b := range in[:n] {
			l.buf = utf8.AppendRune(l.buf, rune(b))
		}
		if len(l.buf) == 0 {
			return 0, err
		}
	}
	n := copy(p, l.buf)
	l.buf = l.buf[n:]
	return n, nil
}

// readLimited reads all of r, failing with ErrTooLarge if more than limit
// bytes are available.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, limit)
	}
	return data, nil
}

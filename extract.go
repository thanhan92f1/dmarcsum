package dmarcsum

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Limits bounds the resources used while extracting reports from untrusted
// input. Zero fields are replaced by the corresponding DefaultLimits value.
type Limits struct {
	// MaxInputBytes is the largest file (or stdin stream) that is read.
	MaxInputBytes int64

	// MaxXMLBytes is the largest single XML document, after decompression.
	MaxXMLBytes int64

	// MaxTotalBytes caps the sum of all bytes produced by decompression
	// while handling one input file, which defeats archives containing
	// many individually small but collectively huge members.
	MaxTotalBytes int64

	// MaxEntries is the maximum number of zip members and MIME parts that
	// are examined per input file.
	MaxEntries int

	// MaxDepth is how many container layers (gzip, zip, MIME message,
	// mbox) may be nested inside each other.
	MaxDepth int
}

// DefaultLimits returns conservative limits suitable for real-world reports,
// which are rarely larger than a few megabytes uncompressed.
func DefaultLimits() Limits {
	return Limits{
		MaxInputBytes: 64 << 20,
		MaxXMLBytes:   32 << 20,
		MaxTotalBytes: 256 << 20,
		MaxEntries:    1000,
		MaxDepth:      4,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxInputBytes <= 0 {
		l.MaxInputBytes = d.MaxInputBytes
	}
	if l.MaxXMLBytes <= 0 {
		l.MaxXMLBytes = d.MaxXMLBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = d.MaxTotalBytes
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	return l
}

// Source is a report together with a description of where it was found,
// for example "mail.mbox: message 3: report.xml.gz".
type Source struct {
	Origin string
	Report *Report
}

// ExtractError describes a problem with one part of the input. Extraction
// continues after such errors, so a single malformed attachment does not
// hide the remaining reports.
type ExtractError struct {
	Origin string
	Err    error
}

func (e *ExtractError) Error() string { return e.Origin + ": " + e.Err.Error() }

func (e *ExtractError) Unwrap() error { return e.Err }

// Reports returns the reports of srcs, in order.
func Reports(srcs []Source) []*Report {
	out := make([]*Report, 0, len(srcs))
	for _, s := range srcs {
		out = append(out, s.Report)
	}
	return out
}

// Extract finds every aggregate report in data. The format is detected from
// the content, not from name, which is only used in Source.Origin and error
// messages. Supported formats are XML, gzip, zip, RFC 5322 messages with
// MIME attachments and mbox files; containers may be nested up to
// Limits.MaxDepth.
//
// The returned error, if not nil, joins one *ExtractError per failed part
// (see errors.Join); reports found in other parts are still returned.
func Extract(name string, data []byte, lim Limits) ([]Source, error) {
	x := &extractor{lim: lim.withDefaults()}
	x.budget = x.lim.MaxTotalBytes
	if int64(len(data)) > x.lim.MaxInputBytes {
		x.fail(name, fmt.Errorf("%w (%d bytes)", ErrTooLarge, x.lim.MaxInputBytes))
	} else {
		x.walk(name, data, 0)
	}
	return x.out, errors.Join(x.errs...)
}

// ExtractReader reads r (bounded by Limits.MaxInputBytes) and calls Extract.
func ExtractReader(name string, r io.Reader, lim Limits) ([]Source, error) {
	lim = lim.withDefaults()
	data, err := readLimited(r, lim.MaxInputBytes)
	if err != nil {
		return nil, &ExtractError{Origin: name, Err: err}
	}
	return Extract(name, data, lim)
}

// ExtractFile extracts reports from a file or, if path is a directory, from
// every regular file below it (in lexical order). Hidden files and
// directories (names starting with ".") inside a directory are skipped.
func ExtractFile(path string, lim Limits) ([]Source, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return extractOne(path, lim)
	}
	var files []string
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != path && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var (
		out  []Source
		errs []error
	)
	for _, f := range files {
		srcs, err := extractOne(f, lim)
		out = append(out, srcs...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return out, errors.Join(errs...)
}

func extractOne(path string, lim Limits) ([]Source, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ExtractReader(path, f, lim)
}

type extractor struct {
	lim     Limits
	budget  int64
	entries int
	out     []Source
	errs    []error
}

func (x *extractor) fail(origin string, err error) {
	x.errs = append(x.errs, &ExtractError{Origin: origin, Err: err})
}

type format int

const (
	formatUnknown format = iota
	formatXML
	formatGzip
	formatZip
	formatMbox
	formatMessage
)

func detect(data []byte) format {
	switch {
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}):
		return formatGzip
	case bytes.HasPrefix(data, []byte("PK\x03\x04")), bytes.HasPrefix(data, []byte("PK\x05\x06")):
		return formatZip
	}
	trimmed := bytes.TrimLeft(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), " \t\r\n")
	switch {
	case bytes.HasPrefix(trimmed, []byte("<")):
		return formatXML
	case bytes.HasPrefix(data, []byte("From ")):
		return formatMbox
	case looksLikeHeader(data):
		return formatMessage
	}
	return formatUnknown
}

// looksLikeHeader reports whether data starts with an RFC 5322 header field
// ("Name: value"), which is how .eml files begin.
func looksLikeHeader(data []byte) bool {
	line, _, _ := bytes.Cut(data, []byte("\n"))
	name, _, ok := bytes.Cut(line, []byte(":"))
	if !ok || len(name) == 0 {
		return false
	}
	for _, c := range name {
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}

func (x *extractor) walk(origin string, data []byte, depth int) {
	f := detect(data)
	if f != formatXML && f != formatUnknown && depth >= x.lim.MaxDepth {
		x.fail(origin, fmt.Errorf("containers nested deeper than %d levels", x.lim.MaxDepth))
		return
	}
	switch f {
	case formatXML:
		x.xml(origin, data)
	case formatGzip:
		x.gzip(origin, data, depth)
	case formatZip:
		x.zip(origin, data, depth)
	case formatMbox:
		x.mbox(origin, data, depth)
	case formatMessage:
		x.message(origin, data, depth)
	default:
		x.fail(origin, errors.New("unrecognised format (expected XML, gzip, zip, e-mail or mbox)"))
	}
}

func (x *extractor) xml(origin string, data []byte) {
	if int64(len(data)) > x.lim.MaxXMLBytes {
		x.fail(origin, fmt.Errorf("%w (%d bytes)", ErrTooLarge, x.lim.MaxXMLBytes))
		return
	}
	rep, err := parseBytes(data)
	if err != nil {
		x.fail(origin, err)
		return
	}
	x.out = append(x.out, Source{Origin: origin, Report: rep})
}

// inflate reads a decompressing stream while enforcing both the per-document
// limit and the remaining per-input budget.
func (x *extractor) inflate(r io.Reader) ([]byte, error) {
	limit := x.lim.MaxXMLBytes
	if x.budget < limit {
		limit = x.budget
	}
	data, err := readLimited(r, limit)
	if err != nil {
		return nil, err
	}
	x.budget -= int64(len(data))
	return data, nil
}

func (x *extractor) gzip(origin string, data []byte, depth int) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		x.fail(origin, fmt.Errorf("gzip: %w", err))
		return
	}
	defer zr.Close()
	out, err := x.inflate(zr)
	if err != nil {
		x.fail(origin, fmt.Errorf("gzip: %w", err))
		return
	}
	x.walk(origin, out, depth+1)
}

func (x *extractor) zip(origin string, data []byte, depth int) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		x.fail(origin, fmt.Errorf("zip: %w", err))
		return
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if !x.takeEntry(origin) {
			return
		}
		member := origin + ": " + f.Name
		// The declared size is attacker controlled, so it is only used to
		// reject early; inflate enforces the real limit.
		if f.UncompressedSize64 > uint64(x.lim.MaxXMLBytes) {
			x.fail(member, fmt.Errorf("%w (%d bytes)", ErrTooLarge, x.lim.MaxXMLBytes))
			continue
		}
		rc, err := f.Open()
		if err != nil {
			x.fail(member, fmt.Errorf("zip: %w", err))
			continue
		}
		out, err := x.inflate(rc)
		_ = rc.Close()
		if err != nil {
			x.fail(member, fmt.Errorf("zip: %w", err))
			continue
		}
		x.walk(member, out, depth+1)
	}
}

func (x *extractor) takeEntry(origin string) bool {
	x.entries++
	if x.entries > x.lim.MaxEntries {
		if x.entries == x.lim.MaxEntries+1 {
			x.fail(origin, fmt.Errorf("more than %d archive members or MIME parts", x.lim.MaxEntries))
		}
		return false
	}
	return true
}

// mbox splits an mbox file on "From " separator lines. Both mboxo and mboxrd
// quote body lines that start with "From ", so a separator is always a line
// that begins with exactly "From ".
func (x *extractor) mbox(origin string, data []byte, depth int) {
	var (
		msgs [][]byte
		cur  []byte
		in   bool
	)
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), len(data)+1)
	sc.Split(scanLinesKeepEnds)
	for sc.Scan() {
		line := sc.Bytes()
		if bytes.HasPrefix(line, []byte("From ")) {
			if in {
				msgs = append(msgs, cur)
			}
			cur, in = nil, true
			continue
		}
		cur = append(cur, line...)
	}
	if in {
		msgs = append(msgs, cur)
	}
	for i, m := range msgs {
		if !x.takeEntry(origin) {
			return
		}
		x.message(fmt.Sprintf("%s: message %d", origin, i+1), m, depth+1)
	}
}

func scanLinesKeepEnds(data []byte, atEOF bool) (int, []byte, error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i+1], nil
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func (x *extractor) message(origin string, data []byte, depth int) {
	msg, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		x.fail(origin, fmt.Errorf("e-mail: %w", err))
		return
	}
	before := len(x.out)
	x.entity(origin, msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"),
		msg.Header.Get("Content-Disposition"), msg.Body, depth)
	if len(x.out) == before && !x.failedUnder(origin) {
		x.fail(origin, errors.New("e-mail: no DMARC report attachment found"))
	}
}

func (x *extractor) failedUnder(origin string) bool {
	for _, e := range x.errs {
		var ee *ExtractError
		if errors.As(e, &ee) && (ee.Origin == origin || strings.HasPrefix(ee.Origin, origin+": ")) {
			return true
		}
	}
	return false
}

// entity handles one MIME entity: multipart containers are descended into,
// leaves are decoded and examined if they may contain a report.
func (x *extractor) entity(origin, ctype, cte, disposition string, body io.Reader, depth int) {
	mediaType, params, err := mime.ParseMediaType(ctype)
	if err != nil {
		mediaType = "text/plain"
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		if depth >= x.lim.MaxDepth {
			x.fail(origin, fmt.Errorf("containers nested deeper than %d levels", x.lim.MaxDepth))
			return
		}
		x.multipart(origin, params["boundary"], body, depth+1)
		return
	}
	name := attachmentName(params, disposition)
	if mediaType == "message/rfc822" {
		data, err := x.decode(cte, body)
		if err != nil {
			x.fail(origin, err)
			return
		}
		if depth >= x.lim.MaxDepth {
			x.fail(origin, fmt.Errorf("containers nested deeper than %d levels", x.lim.MaxDepth))
			return
		}
		x.message(origin+": attached message", data, depth+1)
		return
	}
	if !mayHoldReport(mediaType, name) {
		return
	}
	data, err := x.decode(cte, body)
	if err != nil {
		x.fail(origin, err)
		return
	}
	if name != "" {
		origin += ": " + name
	}
	// Unrecognised attachments (logos, PDFs, signatures) are ignored; a
	// message without any report is reported by message().
	if f := detect(data); f == formatXML || f == formatGzip || f == formatZip {
		x.walk(origin, data, depth)
	}
}

func (x *extractor) multipart(origin, boundary string, body io.Reader, depth int) {
	if boundary == "" {
		x.fail(origin, errors.New("e-mail: multipart without boundary"))
		return
	}
	mr := multipart.NewReader(body, boundary)
	for {
		part, err := mr.NextRawPart()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			x.fail(origin, fmt.Errorf("e-mail: %w", err))
			return
		}
		if !x.takeEntry(origin) {
			return
		}
		x.entity(origin, part.Header.Get("Content-Type"), part.Header.Get("Content-Transfer-Encoding"),
			part.Header.Get("Content-Disposition"), part, depth)
	}
}

func (x *extractor) decode(cte string, body io.Reader) ([]byte, error) {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, &skipSpace{r: body})
	case "quoted-printable":
		r = quotedprintable.NewReader(body)
	case "", "7bit", "8bit", "binary":
		r = body
	default:
		return nil, fmt.Errorf("e-mail: unsupported Content-Transfer-Encoding %q", cte)
	}
	data, err := x.inflate(r)
	if err != nil {
		return nil, fmt.Errorf("e-mail: %w", err)
	}
	return data, nil
}

// skipSpace drops ASCII whitespace; base64.NewDecoder already ignores CR and
// LF but some generators also indent or pad encoded lines with spaces.
type skipSpace struct{ r io.Reader }

func (s *skipSpace) Read(p []byte) (int, error) {
	for {
		n, err := s.r.Read(p)
		j := 0
		for _, c := range p[:n] {
			if c != ' ' && c != '\t' {
				p[j] = c
				j++
			}
		}
		if j > 0 || err != nil {
			return j, err
		}
	}
}

func attachmentName(ctypeParams map[string]string, disposition string) string {
	if _, params, err := mime.ParseMediaType(disposition); err == nil && params["filename"] != "" {
		return params["filename"]
	}
	return ctypeParams["name"]
}

// mayHoldReport decides whether a MIME leaf is worth decoding. Receivers use
// many different content types for the attachment, so anything that is not
// obviously a human-readable body is examined, and plain text parts are
// examined when they carry a file name.
func mayHoldReport(mediaType, name string) bool {
	switch mediaType {
	case "text/plain", "text/html", "text/enriched", "text/calendar":
		return name != ""
	}
	return !strings.HasPrefix(mediaType, "image/") &&
		!strings.HasPrefix(mediaType, "audio/") &&
		!strings.HasPrefix(mediaType, "video/")
}

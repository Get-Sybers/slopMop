// Package weblog reads the requests a web-server log records: the W3C
// extended format of IIS, the error log of HTTP.sys and the common and
// combined formats of Apache httpd and nginx; no I/O.
package weblog

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The formats a log is read in.
const (
	FormatW3C      = "w3c"
	FormatCommon   = "common"
	FormatCombined = "combined"
	// FormatHTTPError is the error log of HTTP.sys, HTTPERR: the requests it
	// answered itself or lost, each with the reason.
	FormatHTTPError = "httperr"
)

// The bounds on what a log costs: evidence is hostile.
const (
	// MaxLine is the longest line that is read as a request. A server takes 8 KiB
	// each of target, referer and user agent, and logs a byte of them as four.
	MaxLine = 256 << 10
	// MaxRequests is the most requests read from one text: a log of 64 MiB,
	// the most text a file keeps, holds fewer of the requests a server writes.
	MaxRequests = 1000000
	// MaxFields is the most fields a #Fields directive names.
	MaxFields = 64
)

// Request is one request a log records.
type Request struct {
	Line    int       // the line of the text that holds the request, from 1
	Time    time.Time // UTC; zero where the line gives none
	Client  string    // who asked
	User    string    // the authenticated user, empty where the log has "-"
	Method  string
	Path    string // decoded
	Query   string // decoded, empty where there is none
	Status  int    // 0 where the line gives none
	Agent   string // the user agent, empty where the log has "-"
	Referer string
	// Reason is why HTTP.sys logged the request in its error log, such as
	// URL; it is empty in any other log.
	Reason string
}

// Log is the requests of a text that is a web-server log.
type Log struct {
	Format    string // which format the text is in
	Requests  []Request
	Lines     int  // the lines of the text, counted as the inventory counts them
	Truncated bool // the text holds more than MaxRequests requests, and those past it are not read
}

// IsLog reports whether a text is a web-server log: every line of it is a
// request, a directive or empty, and its first lines say so before the rest
// is read. Read returns true for the same texts.
func IsLog(text string) bool {
	_, ok := read(text, false)
	return ok
}

// Read returns the requests of a text that is a web-server log, and false for any other text.
func Read(text string) (Log, bool) {
	return read(text, true)
}

// read reads a text as a log, keeping its requests where keep is set.
func read(text string, keep bool) (Log, bool) {
	var log Log
	var ok bool
	switch {
	case isW3C(text):
		log, ok = readW3C(text, keep)
	case isNCSA(text):
		log, ok = readNCSA(text, keep)
	case isHTTPError(text):
		log, ok = readHTTPError(text, keep)
	}
	if !ok {
		return Log{}, false
	}
	log.Lines = strings.Count(text, "\n")
	if text != "" && !strings.HasSuffix(text, "\n") {
		log.Lines++
	}
	return log, true
}

// String is the request on one line: the time, the client, the method, the
// status and the target, which alone holds spaces and stands last. A request
// of the error log of HTTP.sys has its reason after the status, as 400:URL.
func (r Request) String() string {
	stamp := ""
	if !r.Time.IsZero() {
		stamp = r.Time.UTC().Format(time.RFC3339)
	}
	target := r.Path
	if r.Query != "" {
		target += "?" + r.Query
	}
	status := ""
	if r.Status != 0 {
		status = strconv.Itoa(r.Status)
	}
	fields := []string{stamp, r.Client, r.Method, status}
	for i, f := range fields {
		fields[i] = orDash(spaceless(f))
	}
	if r.Reason != "" {
		fields[3] += ":" + spaceless(r.Reason)
	}
	return strings.Join(fields, " ") + " " + unended(orDash(target))
}

// maxVariables is the most variables of one query that are named.
const maxVariables = 64

// Variables returns the names of the variables the query of a request sets,
// each once and in its order: what stands before "=" in each part that "&"
// divides, up to the "[" of an array. A part with no name before "=" is none.
func (r Request) Variables() []string {
	if !strings.Contains(r.Query, "=") {
		return nil
	}
	var names []string
	for part := range strings.SplitSeq(r.Query, "&") {
		name, _, set := strings.Cut(part, "=")
		name, _, _ = strings.Cut(name, "[")
		if !set || !variable(name) || slices.Contains(names, name) {
			continue
		}
		if names = append(names, name); len(names) == maxVariables {
			break
		}
	}
	return names
}

// variable reports whether a text is the name of a variable: letters,
// digits, "_", "-" and "." alone.
func variable(name string) bool {
	for i := range len(name) {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return name != ""
}

// unended escapes a backslash or a backtick that ends a target: bash and
// PowerShell continue such a line on the next, which would join two requests.
func unended(target string) string {
	last := target[len(target)-1]
	if last != '\\' && last != '`' {
		return target
	}
	var b strings.Builder
	b.WriteString(target[:len(target)-1])
	escapeByte(&b, last, '%')
	return b.String()
}

// lines calls visit with each line of a text, its number from 1, and whether
// it is the last and no line break ends it, until visit returns false.
func lines(text string, visit func(n int, line string, cut bool) bool) bool {
	n := 0
	for rest := text; rest != ""; {
		n++
		line, after, ended := strings.Cut(rest, "\n")
		if !visit(n, strings.TrimSuffix(line, "\r"), !ended) {
			return false
		}
		rest = after
	}
	return true
}

// Text is the log with each request as its line and every other line empty,
// so that a line of it has the number it has in the file.
func (l Log) Text() string {
	return l.text(nil)
}

// TextOf is Text with the requests keep does not take left empty too.
func (l Log) TextOf(keep func(Request) bool) string {
	return l.text(keep)
}

func (l Log) text(keep func(Request) bool) string {
	var b strings.Builder
	next := 0
	for n := 1; n <= l.Lines; n++ {
		if next < len(l.Requests) && l.Requests[next].Line == n {
			if r := l.Requests[next]; keep == nil || keep(r) {
				b.WriteString(r.String())
			}
			next++
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// absent reads the "-" a log writes for a value it does not hold.
func absent(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// splitSpaces splits a line at the ASCII space alone: U+2028 and its kind
// are white space to Go and stand inside a field of a log.
func splitSpaces(line string) []string {
	var fields []string
	for f := range strings.SplitSeq(line, " ") {
		if f != "" {
			fields = append(fields, f)
		}
	}
	return fields
}

// percentDecoded decodes the percent-escapes of s once; one that is not
// valid stays as it stands.
func percentDecoded(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			b.WriteByte(hexValue(s[i+1])<<4 | hexValue(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hexValue(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// kept writes each byte of s that could break a line or a field, or is no
// valid UTF-8, as an escape that starts with mark ('%' gives %0A, '\\'
// gives \x0A): a control, a line or paragraph separator, a format character.
func kept(s string, mark byte) string {
	if utf8.ValidString(s) && strings.IndexFunc(s, breaks) < 0 {
		return s
	}
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if r == utf8.RuneError && size == 1 || breaks(r) {
			for i := range size {
				escapeByte(&b, s[i], mark)
			}
		} else {
			b.WriteString(s[:size])
		}
		s = s[size:]
	}
	return b.String()
}

func breaks(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
}

func escapeByte(b *strings.Builder, c, mark byte) {
	const digits = "0123456789ABCDEF"
	b.WriteByte(mark)
	if mark == '\\' {
		b.WriteByte('x')
	}
	b.WriteByte(digits[c>>4])
	b.WriteByte(digits[c&0xf])
}

// spaceless percent-encodes the white space of a field of String.
func spaceless(s string) string {
	if strings.IndexFunc(s, unicode.IsSpace) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsSpace(r) {
			b.WriteRune(r)
			continue
		}
		var buf [utf8.UTFMax]byte
		for _, c := range buf[:utf8.EncodeRune(buf[:], r)] {
			escapeByte(&b, c, '%')
		}
	}
	return b.String()
}

// target sets the path and the query of r from a request target, each
// decoded once and kept on one line.
func (r *Request) target(t string) {
	path, query, _ := strings.Cut(t, "?")
	r.Path = kept(percentDecoded(path), '%')
	r.Query = kept(queryDecoded(query), '%')
}

// queryDecoded decodes a query as a form does: + is a space, and %2B a +.
func queryDecoded(q string) string {
	return percentDecoded(strings.ReplaceAll(q, "+", " "))
}

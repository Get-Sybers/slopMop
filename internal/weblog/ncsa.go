package weblog

import (
	"strings"
	"time"
)

const (
	// firstLines is how many lines that are not empty must each be a request
	// for a text to be a log of the common or combined format.
	firstLines = 5
	ncsaTime   = "02/Jan/2006:15:04:05 -0700"
)

// isNCSA looks at the first lines of a text alone, so that a text that is no
// log is refused before the rest of it is read.
func isNCSA(text string) bool {
	seen, ok := 0, true
	lines(text, func(_ int, line string, cut bool) bool {
		switch {
		case line == "":
		case ncsaWhole(line):
			seen++
		default:
			ok = cut && ncsaCut(line)
		}
		return ok && seen < firstLines
	})
	return ok && seen > 0
}

func ncsaWhole(line string) bool {
	_, _, ok := ncsaRequest(0, line)
	return ok
}

// readNCSA reads every line of a text as a request, an empty line or, last,
// a request cut short. It is false for a text with any other line.
func readNCSA(text string, keep bool) (Log, bool) {
	log := Log{Format: FormatCommon}
	ok := lines(text, func(n int, line string, cut bool) bool {
		r, combined, ok := ncsaRequest(n, line)
		switch {
		case !ok:
			return line == "" || cut && ncsaCut(line)
		case len(log.Requests) == MaxRequests:
			log.Truncated = true
		case keep:
			if len(log.Requests) == 0 && combined {
				log.Format = FormatCombined
			}
			log.Requests = append(log.Requests, r)
		}
		return true
	})
	return log, ok
}

// ncsaCut reports whether a line is a request cut short, as the last line of a
// log copied while it was written is: it holds no more than a request holds
// up to where it ends.
func ncsaCut(line string) bool {
	host, rest, found := strings.Cut(line, " ")
	if len(line) > MaxLine || host == "" || strings.Trim(host, hostBytes) != "" {
		return false
	}
	if !found || rest == "" || rest == "-" {
		return true
	}
	rest, found = strings.CutPrefix(rest, "- ")
	if !found {
		return false
	}
	// Before its time, the user is a word: a cut line holds no more of it.
	j := strings.Index(rest, " [")
	if j < 0 {
		return !strings.ContainsAny(strings.TrimSuffix(rest, " "), ` "[`)
	}
	stamp := rest[j+2:]
	if len(stamp) < len(ncsaTime) {
		return timeStarts(stamp)
	}
	if _, err := time.Parse(ncsaTime, stamp[:len(ncsaTime)]); err != nil {
		return false
	}
	rest = stamp[len(ncsaTime):]
	if rest == "" || rest == "]" {
		return true
	}
	rest, found = strings.CutPrefix(rest, "] ")
	if !found || !strings.HasPrefix(rest, `"`) && rest != "" {
		return false
	}
	// A request not yet closed is cut inside its quotes; one that is closed is followed by its status.
	_, after, closed := quoted(rest)
	if !closed || after == "" {
		return true
	}
	after, found = strings.CutPrefix(after, " ")
	status, bytes, more := strings.Cut(after, " ")
	if !found || !more {
		return found && (status == "-" || len(status) <= 3 && (status == "" || isDigits(status)))
	}
	// Past the bytes the line is a request whole, so a cut one ends in them.
	return (status == "-" || statusCode(status) != 0) && (bytes == "" || bytes == "-" || isDigits(bytes))
}

// hostBytes are the bytes of an address or a host name, as a server writes the client.
const hostBytes = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.:-_%[]"

// timeStarts reports whether s is the start of a time as ncsaTime lays it out.
func timeStarts(s string) bool {
	for i := range len(s) {
		c, l := s[i], ncsaTime[i]
		switch {
		case l >= '0' && l <= '9':
			if c < '0' || c > '9' {
				return false
			}
		case l >= 'A' && l <= 'z':
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
				return false
			}
		case l == '-':
			if c != '-' && c != '+' {
				return false
			}
		case c != l:
			return false
		}
	}
	return true
}

// ncsaRequest reads host ident user [time] "request" status bytes, and the
// quoted referer and user agent of the combined format after it.
func ncsaRequest(n int, line string) (Request, bool, bool) {
	if len(line) > MaxLine {
		return Request{}, false, false
	}
	// The second field is "-" wherever httpd and nginx write it, so a line
	// that puts a virtual host first does not give the host as the client.
	host, rest, _ := strings.Cut(line, " ")
	ident, rest, _ := strings.Cut(rest, " ")
	if host == "" || ident != "-" {
		return Request{}, false, false
	}
	r := Request{Line: n, Client: kept(absent(host), '\\')}
	user, rest, ok := userAndTime(rest, &r)
	if !ok {
		return Request{}, false, false
	}
	if user != `""` {
		r.User = kept(absent(unescaped(user)), '\\')
	}
	request, rest, ok := quoted(rest)
	if !ok || !strings.HasPrefix(rest, " ") {
		return Request{}, false, false
	}
	status, rest, _ := strings.Cut(rest[1:], " ")
	bytes, rest, _ := strings.Cut(rest, " ")
	if status != "-" && statusCode(status) == 0 || bytes != "-" && !isDigits(bytes) {
		return Request{}, false, false
	}
	r.Status = statusCode(status)
	r.request(unescaped(request))
	referer, rest, ok := quoted(rest)
	if !ok {
		return r, false, true
	}
	agent, _, ok := quoted(strings.TrimPrefix(rest, " "))
	if !ok {
		return r, false, true
	}
	r.Referer = kept(absent(unescaped(referer)), '\\')
	r.Agent = kept(absent(unescaped(agent)), '\\')
	return r, true, true
}

// userAndTime finds the first " [time] " that holds a valid time and is followed
// by a quotation mark: the user stands before it. A server escapes that mark in a
// user, and no space or bracket, so a user that holds a time forges none.
func userAndTime(rest string, r *Request) (string, string, bool) {
	for from := 0; ; {
		j := strings.Index(rest[from:], " [")
		if j < 0 {
			return "", "", false
		}
		j += from
		end := j + 2 + len(ncsaTime)
		if j > 0 && end <= len(rest) && strings.HasPrefix(rest[end:], `] "`) {
			if t, err := time.Parse(ncsaTime, rest[j+2:end]); err == nil {
				r.Time = t.UTC()
				return rest[:j], rest[end+2:], true
			}
		}
		from = j + 1
	}
}

// quoted reads a field in quotes, in which a backslash escapes the byte
// after it, and returns it as written and what follows it.
func quoted(s string) (string, string, bool) {
	if !strings.HasPrefix(s, `"`) {
		return "", "", false
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return s[1:i], s[i+1:], true
		}
	}
	return "", "", false
}

// unescaped reads the escapes httpd and nginx write in a field: \" \\ \b
// \n \r \t \v, and \x with two hexadecimal digits. Any other stands.
func unescaped(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		switch c := s[i+1]; c {
		case '"', '\\':
			b.WriteByte(c)
		case 'b':
			b.WriteByte('\b')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case 'x':
			if i+3 < len(s) && isHexDigit(s[i+2]) && isHexDigit(s[i+3]) {
				b.WriteByte(hexValue(s[i+2])<<4 | hexValue(s[i+3]))
				i += 2
			} else {
				b.WriteString(`\x`)
			}
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
		i++
	}
	return b.String()
}

// request reads a request line: a method, a target and, after HTTP/1.0, a
// protocol. A line of another shape has no method and stands as the path.
func (r *Request) request(line string) {
	parts := strings.Split(line, " ")
	if len(parts) < 2 || !isMethod(parts[0]) {
		r.Path = kept(absent(line), '%')
		return
	}
	last := len(parts)
	if last > 2 && strings.HasPrefix(parts[last-1], "HTTP/") {
		last--
	}
	r.Method = parts[0]
	r.target(strings.Join(parts[1:last], " "))
}

func isMethod(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, c := range []byte(s) {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// statusCode reads a status of three digits, and 0 for anything else.
func statusCode(s string) int {
	if len(s) != 3 || !isDigits(s) {
		return 0
	}
	return int(s[0]-'0')*100 + int(s[1]-'0')*10 + int(s[2]-'0')
}

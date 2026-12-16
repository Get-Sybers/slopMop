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

func isNCSA(text string) bool {
	seen := 0
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		if _, _, ok := ncsaRequest(0, line); !ok {
			return false
		}
		if seen++; seen == firstLines {
			break
		}
	}
	return seen > 0
}

func readNCSA(text string) Log {
	log := Log{Format: FormatCommon}
	i := -1
	for line := range strings.SplitSeq(text, "\n") {
		i++
		r, combined, ok := ncsaRequest(i+1, strings.TrimSuffix(line, "\r"))
		if !ok {
			continue
		}
		if len(log.Requests) == MaxRequests {
			log.Truncated = true
			break
		}
		if len(log.Requests) == 0 && combined {
			log.Format = FormatCombined
		}
		log.Requests = append(log.Requests, r)
	}
	return log
}

// ncsaRequest reads host ident user [time] "request" status bytes, and the
// quoted referer and user agent of the combined format after it.
func ncsaRequest(n int, line string) (Request, bool, bool) {
	if len(line) > MaxLine {
		return Request{}, false, false
	}
	host, rest, _ := strings.Cut(line, " ")
	ident, rest, _ := strings.Cut(rest, " ")
	if host == "" || ident == "" {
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

// userAndTime finds the first " [time] " that holds a valid time: the user
// stands before it, and a server does not escape a space in a user.
func userAndTime(rest string, r *Request) (string, string, bool) {
	for from := 0; ; {
		j := strings.Index(rest[from:], " [")
		if j < 0 {
			return "", "", false
		}
		j += from
		end := j + 2 + len(ncsaTime)
		if j > 0 && len(rest) >= end+2 && rest[end:end+2] == "] " {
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

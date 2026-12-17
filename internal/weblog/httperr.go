package weblog

import (
	"strings"
	"time"
)

// The error log of HTTP.sys with no #Fields: directive has its fields in a
// fixed order: nine, then the status, the site and the reason; a later
// server adds the queue after them, and the stream before the status.
const (
	errorFixed = 9
	errorLeast = errorFixed + 3
	errorMost  = errorFixed + 5
	w3cTime    = "2006-01-02 15:04:05"
)

// isHTTPError looks at the first lines of a text alone, as isNCSA does.
func isHTTPError(text string) bool {
	seen, ok := 0, true
	lines(text, func(_ int, line string, cut bool) bool {
		switch _, whole := errorRequest(0, line); {
		case line == "":
		case whole:
			seen++
		default:
			ok = cut && errorCut(line)
		}
		return ok && seen < firstLines
	})
	return ok && seen > 0
}

// readHTTPError reads every line of a text as a request of the error log, an
// empty line or, last, a request cut short. It is false for any other text.
func readHTTPError(text string, keep bool) (Log, bool) {
	log := Log{Format: FormatHTTPError}
	ok := lines(text, func(n int, line string, cut bool) bool {
		r, ok := errorRequest(n, line)
		switch {
		case !ok:
			return line == "" || cut && errorCut(line)
		case len(log.Requests) == MaxRequests:
			log.Truncated = true
		case keep:
			log.Requests = append(log.Requests, r)
		}
		return true
	})
	return log, ok
}

// errorRequest reads a line of the error log by the place of its fields:
// date, time, client and its port, server and its port, version, method,
// target, then the status, the site and the reason.
func errorRequest(n int, line string) (Request, bool) {
	if len(line) > MaxLine {
		return Request{}, false
	}
	values := splitSpaces(line)
	if len(values) < errorLeast || len(values) > errorMost {
		return Request{}, false
	}
	rest := values[errorFixed:]
	if len(rest) == errorMost-errorFixed {
		rest = rest[1:]
	}
	at, err := time.Parse(w3cTime, values[0]+" "+values[1])
	status, version := rest[0], values[6]
	switch {
	case err != nil, !address(values[2]), !port(values[3]), !address(values[4]), !port(values[5]):
		return Request{}, false
	case version != "-" && !strings.HasPrefix(version, "HTTP/"), status != "-" && statusCode(status) == 0:
		return Request{}, false
	}
	r := Request{
		Line: n, Time: at.UTC(), Client: kept(absent(values[2]), '\\'), Method: kept(absent(values[7]), '\\'),
		Status: statusCode(status), Reason: kept(absent(rest[2]), '\\'),
	}
	if target := absent(values[8]); target != "" {
		r.target(target)
	}
	return r, true
}

// errorCut reports a line cut short: fewer fields than a request has, and
// a date and a time as far as they go.
func errorCut(line string) bool {
	values := splitSpaces(line)
	if len(line) > MaxLine || len(values) == 0 || len(values) >= errorLeast {
		return false
	}
	if len(values) == 1 {
		return len(values[0]) <= len("2006-01-02") && strings.Trim(values[0], "0123456789-") == ""
	}
	_, err := time.Parse("2006-01-02", values[0])
	return err == nil && len(values[1]) <= len("15:04:05") && strings.Trim(values[1], "0123456789:") == ""
}

// address reports an address as the log writes one, or the hyphen of none.
func address(s string) bool {
	return s != "" && strings.Trim(s, hostBytes) == ""
}

func port(s string) bool {
	return s == "-" || isDigits(s)
}

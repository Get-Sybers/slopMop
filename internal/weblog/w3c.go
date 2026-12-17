package weblog

import (
	"slices"
	"strings"
	"time"
)

const fieldsDirective = "#Fields:"

// The fields the error log of HTTP.sys names: the target whole, the query
// after "?", and the reason of the error.
const (
	fieldURI    = "cs-uri"
	fieldReason = "s-reason"
)

// isW3C reports whether the text opens with a block of directives, the first
// of the form #Name:, that holds a #Fields: directive naming a request.
func isW3C(text string) bool {
	first := true
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if first && line == "" {
			continue
		}
		if first && !isDirective(line) || !strings.HasPrefix(line, "#") {
			return false
		}
		first = false
		if names, ok := fieldNames(line); ok && (slices.Contains(names, "cs-method") || slices.Contains(names, "cs-uri-stem") ||
			slices.Contains(names, fieldURI)) {
			return true
		}
	}
	return false
}

// directiveBytes are those of the name of a directive.
const directiveBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-"

// isDirective reports whether line opens with # and a name of letters and
// hyphens that a colon ends, as every directive of the format does.
func isDirective(line string) bool {
	name, _, found := strings.Cut(line[min(len(line), 1):], ":")
	if !strings.HasPrefix(line, "#") || !found || name == "" {
		return false
	}
	return strings.Trim(name, directiveBytes) == ""
}

// fieldNames reads the names a #Fields: directive gives, in lower case.
func fieldNames(line string) ([]string, bool) {
	if len(line) > MaxLine || !strings.HasPrefix(line, fieldsDirective) {
		return nil, false
	}
	names := splitSpaces(strings.ToLower(line[len(fieldsDirective):]))
	if len(names) == 0 || len(names) > MaxFields {
		return nil, false
	}
	return names, true
}

// readW3C reads every line of a text as a directive, a request of the
// latest #Fields: directive, an empty line or, last, a line cut short. It is
// false for a text with any other line.
func readW3C(text string, keep bool) (Log, bool) {
	log := Log{Format: FormatW3C}
	var names []string
	ok := lines(text, func(n int, line string, cut bool) bool {
		if strings.HasPrefix(line, "#") {
			if strings.HasPrefix(line, fieldsDirective) {
				names, _ = fieldNames(line)
				// The error log of HTTP.sys is the one that gives a reason.
				if slices.Contains(names, fieldReason) {
					log.Format = FormatHTTPError
				}
			}
			return isDirective(line) || cut && strings.Trim(line[1:], directiveBytes) == ""
		}
		if line == "" {
			return true
		}
		if len(line) > MaxLine || names == nil {
			return false
		}
		values := splitSpaces(line)
		switch {
		case len(values) != len(names):
			return cut && len(values) < len(names)
		case len(log.Requests) == MaxRequests:
			log.Truncated = true
		case keep:
			log.Requests = append(log.Requests, w3cRequest(n, names, values))
		}
		return true
	})
	return log, ok
}

func w3cRequest(n int, names, values []string) Request {
	field := map[string]string{}
	for i, name := range names {
		field[name] = absent(values[i])
	}
	// The server writes a space as + in a header; a path and a query hold + of their own.
	header := func(name string) string {
		return kept(strings.ReplaceAll(field[name], "+", " "), '\\')
	}
	r := Request{
		Line:    n,
		Client:  kept(field["c-ip"], '\\'),
		User:    header("cs-username"),
		Method:  kept(field["cs-method"], '\\'),
		Path:    kept(percentDecoded(field["cs-uri-stem"]), '%'),
		Query:   kept(queryDecoded(field["cs-uri-query"]), '%'),
		Agent:   header("cs(user-agent)"),
		Referer: header("cs(referer)"),
	}
	if r.Referer == "" {
		r.Referer = header("cs(referrer)")
	}
	if !slices.Contains(names, "cs-uri-stem") && field[fieldURI] != "" {
		r.target(field[fieldURI])
	}
	r.Reason = kept(field[fieldReason], '\\')
	r.Status = statusCode(field["sc-status"])
	if field["date"] != "" && field["time"] != "" {
		if t, err := time.Parse("2006-01-02 15:04:05", field["date"]+" "+field["time"]); err == nil {
			r.Time = t.UTC()
		}
	}
	return r
}

package weblog

import (
	"slices"
	"strings"
	"time"
)

const fieldsDirective = "#Fields:"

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
		if names, ok := fieldNames(line); ok && (slices.Contains(names, "cs-method") || slices.Contains(names, "cs-uri-stem")) {
			return true
		}
	}
	return false
}

// isDirective reports whether line opens with # and a name of letters and
// hyphens that a colon ends, as every directive of the format does.
func isDirective(line string) bool {
	name, _, found := strings.Cut(line[min(len(line), 1):], ":")
	if !strings.HasPrefix(line, "#") || !found || name == "" {
		return false
	}
	for _, c := range []byte(name) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '-' {
			return false
		}
	}
	return true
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

func readW3C(text string) Log {
	log := Log{Format: FormatW3C}
	var names []string
	i := -1
	for line := range strings.SplitSeq(text, "\n") {
		i++
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, "#") {
			if strings.HasPrefix(line, fieldsDirective) {
				names, _ = fieldNames(line)
			}
			continue
		}
		if len(line) > MaxLine || names == nil {
			continue
		}
		values := splitSpaces(line)
		if len(values) != len(names) {
			continue
		}
		if len(log.Requests) == MaxRequests {
			log.Truncated = true
			break
		}
		log.Requests = append(log.Requests, w3cRequest(i+1, names, values))
	}
	return log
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
		Query:   kept(percentDecoded(field["cs-uri-query"]), '%'),
		Agent:   header("cs(user-agent)"),
		Referer: header("cs(referer)"),
	}
	if r.Referer == "" {
		r.Referer = header("cs(referrer)")
	}
	r.Status = statusCode(field["sc-status"])
	if field["date"] != "" && field["time"] != "" {
		if t, err := time.Parse("2006-01-02 15:04:05", field["date"]+" "+field["time"]); err == nil {
			r.Time = t.UTC()
		}
	}
	return r
}

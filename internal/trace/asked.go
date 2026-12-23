package trace

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/get-sybers/slopmop/internal/parse"
	"github.com/get-sybers/slopmop/internal/weblog"
)

// Asked is one request of a web-server log that uses a file among the
// evidence. At is the time of the request: a web-server log is the one file
// whose lines the trace takes a time from.
type Asked struct {
	Log    string
	Line   int
	At     time.Time
	Client string
	// Text is the request as its line, cut as a line of evidence is.
	Text string
	// Variables are those the request sets that the file reads.
	Variables []string
}

// Requests is how the requests of the logs use a file: how many, from the
// time of the first until that of the last, and the earliest of them.
type Requests struct {
	Count       int
	First, Last time.Time
	Kept        []Asked
}

// Span is from the first request that shows something until the last, by
// the times the requests give.
type Span struct {
	First, Last time.Time
}

// maxAsked is how many of the requests that use a file its step keeps.
const maxAsked = 24

// What a span of a log is of.
const (
	spanActivity = "a\x00"
	spanTool     = "k\x00"
	spanTactic   = "t\x00"
)

// take widens a span to hold an instant; a request with no time widens none.
func (sp *Span) take(at time.Time) {
	if at.IsZero() {
		return
	}
	if sp.First.IsZero() || at.Before(sp.First) {
		sp.First = at
	}
	if at.After(sp.Last) {
		sp.Last = at
	}
}

// At returns the time of the request on a line that the step of a log keeps
// as evidence. A line of any other file has no time of its own.
func (s Step) At(line int) (time.Time, bool) {
	at, ok := s.stamps[line]
	return at, ok
}

// Showing returns when the requests of a log show an activity.
func (s Step) Showing(activity string) (Span, bool) {
	return s.span(spanActivity + activity)
}

// Sending returns when the requests of a log carry the user agent of a known tool.
func (s Step) Sending(tool string) (Span, bool) {
	return s.span(spanTool + tool)
}

// During returns when the requests of a log show a tactic.
func (s Step) During(tactic string) (Span, bool) {
	return s.span(spanTactic + tactic)
}

// Held returns when the requests of a log that are read hold the indicator
// at a place among Matches.
func (s Step) Held(match int) (Span, bool) {
	if match < 0 || match >= len(s.held) || s.held[match].First.IsZero() {
		return Span{}, false
	}
	return s.held[match], true
}

func (s Step) span(key string) (Span, bool) {
	sp, ok := s.spans[key]
	return sp, ok
}

// widen takes an instant into the span of a key; a request with no time widens none.
func (s *Step) widen(key string, at time.Time) {
	if at.IsZero() {
		return
	}
	if s.spans == nil {
		s.spans = map[string]Span{}
	}
	sp := s.spans[key]
	sp.take(at)
	s.spans[key] = sp
}

// stamp keeps the time of the request on a line the step keeps.
func (s *Step) stamp(log *weblog.Log, line int) {
	if at := timeOf(log, line); !at.IsZero() {
		if s.stamps == nil {
			s.stamps = map[int]time.Time{}
		}
		s.stamps[line] = at
	}
}

// timeOf returns the time of the request a log holds on a line, and the zero
// time where the line holds none or its request gives none.
func timeOf(log *weblog.Log, line int) time.Time {
	i := sort.Search(len(log.Requests), func(i int) bool { return log.Requests[i].Line >= line })
	if i == len(log.Requests) || log.Requests[i].Line != line {
		return time.Time{}
	}
	return log.Requests[i].Time
}

// date gives the step of a log the times of its requests: of each line an
// activity keeps, and of the first and the last line that shows it.
func (s *Step) date(log *weblog.Log) {
	for _, hit := range s.Activities {
		for _, e := range hit.Evidence {
			s.stamp(log, e.Line)
		}
		if len(hit.Evidence) == 0 {
			continue
		}
		for _, line := range []int{hit.Evidence[0].Line, hit.LastLine} {
			at := timeOf(log, line)
			s.widen(spanActivity+hit.Name, at)
			for _, name := range hit.Tactics {
				s.widen(spanTactic+name, at)
			}
		}
	}
}

// hold dates the indicators of a log: the client or the user agent of
// requests by the first and the last of them that are read, and one that
// stands in a target by the first request that holds it, where it is kept.
func (s *Step) hold(log *weblog.Log, read func(weblog.Request) bool) {
	s.held = make([]Span, len(s.Matches))
	at := make(map[string]int, len(s.Matches))
	for i, m := range s.Matches {
		at[m.Value] = i
		s.held[i].take(timeOf(log, m.Line))
	}
	for _, r := range log.Requests {
		if r.Time.IsZero() || !read(r) {
			continue
		}
		if i, is := at[r.Client]; is && s.Matches[i].Type != UserAgent {
			s.held[i].take(r.Time)
		}
		if i, is := at[shortened(r.Agent)]; is && s.Matches[i].Type == UserAgent {
			s.held[i].take(r.Time)
		}
	}
}

// link is a file among the evidence as a request can name it: the parts of
// its path, in lower case, and whether it shows something by itself.
type link struct {
	step   int
	parts  []string
	marked bool
}

// links are the files of one name, and whether one of them is marked.
type links struct {
	files  []link
	marked bool
}

// use gathers the requests that use one file.
type use struct {
	count       int
	first, last time.Time
	kept        []Asked
}

// tie gives each file the requests of the logs that use it, and each log the
// files its requests use: a name of the request names the file, and one of
// the two shows something, the request by an activity or the file by a mark.
func tie(steps []Step, read []Reading, text func(path string) string, tables Tables) {
	logs := false
	for i := range steps {
		logs = logs || steps[i].Log != ""
	}
	if !logs {
		return
	}
	byName := map[string]*links{}
	for i, s := range steps {
		parts := pathParts(s.File.Path)
		if len(parts) == 0 {
			continue
		}
		// A log is marked by nothing: what its requests show is theirs.
		marked := s.Log == "" && (len(s.Activities) > 0 || len(s.Known) > 0 || len(s.IntelHits) > 0 ||
			len(s.Holds) > 0 || tables.Named != nil && tables.Named(s.File.Path))
		of := byName[parts[len(parts)-1]]
		if of == nil {
			of = &links{}
			byName[parts[len(parts)-1]] = of
		}
		of.files = append(of.files, link{step: i, parts: parts, marked: marked})
		of.marked = of.marked || marked
	}
	uses := map[int]*use{}
	fields := map[int][]string{}
	injected := bind(steps, read, byName)
	for i := range read {
		if steps[i].Log == "" {
			continue
		}
		// The requests of a log are read again here, one log at a time.
		log := requests(steps[i].File, text(steps[i].File.Path), tables)
		if log == nil {
			continue
		}
		acts := map[int]bool{}
		for _, n := range read[i].acts {
			acts[n] = true
		}
		// A request that injects code uses the files that hold the code and
		// those its commands name, beside the file its path names.
		usedBy := make([][]int, len(read[i].codes))
		for n, c := range read[i].codes {
			usedBy[n] = injected.uses(c)
		}
		carried := read[i].carried
		asks := map[int]bool{}
		for n, r := range log.Requests {
			// A request HTTP.sys refused reached no file of the server.
			var used []int
			if !tables.Reasons.Refused(r) {
				used = named(r, acts[r.Line], byName)
			}
			if len(carried) > 0 && carried[0].request == n {
				if code := carried[0].code; code >= 0 && !carried[0].refused {
					for _, at := range usedBy[code] {
						if at != i && !slices.Contains(used, at) {
							used = append(used, at)
						}
					}
				}
				carried = carried[1:]
			}
			for _, at := range used {
				if _, known := fields[at]; !known {
					fields[at] = tables.Fields.Read(text(steps[at].File.Path))
				}
				u := uses[at]
				if u == nil {
					u = &use{}
					uses[at] = u
				}
				u.take(steps[i].File.Path, r, fields[at])
				asks[at] = true
			}
		}
		for at := range asks {
			steps[i].Asks = append(steps[i].Asks, steps[at].File.Path)
		}
		sort.Strings(steps[i].Asks)
		injected.settle(steps, i, read[i].codes)
	}
	for at, u := range uses {
		steps[at].Requests = Requests{Count: u.count, First: u.first, Last: u.last, Kept: u.kept}
	}
}

// take counts a request that uses the file, and keeps it where it is among
// the earliest: by its time, then by its log and its line.
func (u *use) take(log string, r weblog.Request, fields []string) {
	u.count++
	if !r.Time.IsZero() {
		if u.first.IsZero() || r.Time.Before(u.first) {
			u.first = r.Time
		}
		if r.Time.After(u.last) {
			u.last = r.Time
		}
	}
	a := Asked{Log: log, Line: r.Line, At: r.Time, Client: r.Client}
	at := sort.Search(len(u.kept), func(i int) bool { return earlier(a, u.kept[i]) })
	if at == maxAsked {
		return
	}
	// What is kept of a request is its own: a log is let go of once it is tied.
	a.Client, a.Text = strings.Clone(a.Client), shortened(r.String())
	for _, name := range r.Variables() {
		if slices.Contains(fields, name) {
			a.Variables = append(a.Variables, strings.Clone(name))
		}
	}
	u.kept = slices.Insert(u.kept, at, a)
	if len(u.kept) > maxAsked {
		u.kept = u.kept[:maxAsked]
	}
}

// earlier orders two requests by their time, one with no time last, then by
// the log that holds each and by its line.
func earlier(a, b Asked) bool {
	switch {
	case a.At.IsZero() != b.At.IsZero():
		return !a.At.IsZero()
	case !a.At.Equal(b.At):
		return a.At.Before(b.At)
	case a.Log != b.Log:
		return a.Log < b.Log
	}
	return a.Line < b.Line
}

// named returns the steps of the files a request uses, each once. A name
// fits a file where the name of the file ends it and the folders before
// agree as far as both go; a name several files fit equally names none.
func named(r weblog.Request, shows bool, byName map[string]*links) []int {
	var steps []int
	usedNames(r, func(name string) {
		of := byName[strings.ToLower(parse.BaseName(name))]
		if of == nil || !shows && !of.marked {
			return
		}
		parts := pathParts(name)
		best, tied := 0, false
		var fits link
		for _, l := range of.files {
			run := trailing(parts, l.parts)
			if run < min(len(parts), len(l.parts)) {
				continue
			}
			switch {
			case run > best:
				best, fits, tied = run, l, false
			case run == best:
				tied = true
			}
		}
		// The file a name fits best is the one it names, marked or not.
		if best > 0 && !tied && (shows || fits.marked) && !slices.Contains(steps, fits.step) {
			steps = append(steps, fits.step)
		}
	})
	return steps
}

// trailing counts the parts two paths end in alike.
func trailing(a, b []string) int {
	n := 0
	for n < len(a) && n < len(b) && a[len(a)-1-n] == b[len(b)-1-n] {
		n++
	}
	return n
}

// maxNames is the most names of one request that are tried.
const maxNames = 16

// notFound is the status of a request for what the server does not hold.
const notFound = 404

// usedNames calls visit with each file name a request uses: its path, where
// the server found it, and each word of a value of its query that is a path
// or a name with an extension. An address gives the path after its host.
func usedNames(r weblog.Request, visit func(name string)) {
	// A path the server did not find names no file.
	if r.Status != notFound {
		visit(r.Path)
	}
	if !strings.ContainsAny(r.Query, `/\.`) {
		return
	}
	tried := 1
	for part := range strings.SplitSeq(r.Query, "&") {
		// A part that sets no variable is a value by itself.
		value := part
		if _, set, found := strings.Cut(part, "="); found {
			value = set
		}
		for word := range strings.FieldsSeq(value) {
			word = strings.Trim(word, "\"'`;,()<>|")
			if _, after, found := strings.Cut(word, "://"); found {
				_, word, _ = strings.Cut(after, "/")
			}
			if cut := strings.IndexAny(word, "?#"); cut >= 0 {
				word = word[:cut]
			}
			if !strings.ContainsAny(word, `/\`) && !extended(word) {
				continue
			}
			visit(word)
			if tried++; tried == maxNames {
				return
			}
		}
	}
}

// extended reports whether a word is a file name with an extension: letters,
// digits, "_", "-" and "." with a dot inside it.
func extended(word string) bool {
	dot := strings.LastIndexByte(word, '.')
	if dot <= 0 || dot == len(word)-1 {
		return false
	}
	for i := range len(word) {
		c := word[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// pathParts returns the parts of a path that name something, in lower
// case: a step upward, a drive and an empty part name nothing.
func pathParts(path string) []string {
	var parts []string
	for part := range strings.FieldsFuncSeq(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == "." || part == ".." || strings.HasSuffix(part, ":") {
			continue
		}
		parts = append(parts, strings.ToLower(part))
	}
	return parts
}

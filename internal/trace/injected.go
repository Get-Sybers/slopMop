package trace

import (
	"slices"
	"sort"
	"strings"

	"github.com/get-sybers/slopmop/internal/activity"
	"github.com/get-sybers/slopmop/internal/evidence"
	"github.com/get-sybers/slopmop/internal/injection"
	"github.com/get-sybers/slopmop/internal/parse"
	"github.com/get-sybers/slopmop/internal/weblog"
)

// Injection is code that requests of a web-server log inject into a page the
// server compiles: what it starts, who sent it and when, and the files among
// the evidence that hold the same code or that its commands write.
type Injection struct {
	// Form names how the code is injected, such as NemesIIS.
	Form string
	// Code is the code made readable; it is empty where it is not read.
	Code string
	// Commands are the command lines the code starts, as far as it writes
	// them, Fed where each line it does not write comes from, and Takes the
	// fields of the request it reads: what a request sent in one is in no log.
	Commands, Fed, Takes []string
	// Tools are the commands those lines run, each once.
	Tools []string
	// Pages are the pages the requests have the server compile, Clients who
	// sent them and Statuses how the server answered, each once.
	Pages, Clients []string
	Statuses       []int
	// Requests is how many requests carry the code, from when until when,
	// and the earliest of them.
	Requests Requests
	// Refused is how many of them HTTP.sys answered itself, so that no
	// application read them, and Reasons the reasons it gave, each once.
	Refused int
	Reasons []string
	// Held names the files that hold the code, as a compiled page does, and
	// Wrote the files its commands write.
	Held, Wrote []string
}

// Held is injected code a file that is no log holds: a page the server
// compiled keeps the path it was compiled for, and the code with it.
type Held struct {
	Form, Code                  string
	Commands, Fed, Takes, Tools []string
	Page                        string
}

// The most that is kept of the code of one file: evidence is hostile.
const (
	// MaxInjections is how many different codes a log keeps.
	MaxInjections = 4096
	// maxHeld is how many different codes any other file keeps.
	maxHeld = 16
	// maxListed is how many pages and clients one code lists.
	maxListed = 64
)

// spanRun is the span of a command that injected code starts.
const spanRun = "r\x00"

// sent is one code the requests of a log inject: the tools its commands
// run, the files they write, and each page its requests name. reached says
// that a request the server read carries it: one HTTP.sys did not refuse.
type sent struct {
	code                 injection.Code
	tools, writes, pages []string
	reached              bool
}

// carried is one request of a log that injects code: where the request
// stands among those of the log, and its code among the codes of the log,
// or -1 for a code past the most a log keeps. refused says HTTP.sys answered it.
type carried struct {
	request, code int
	refused       bool
}

// CodeKey tells one injected code from another.
func CodeKey(form, code string) string {
	return form + "\x00" + code
}

func key(c injection.Code) string {
	return CodeKey(c.Form, c.Text)
}

// names returns the paths and the file names a code holds: those of the
// command lines it starts and those of its string literals.
func names(c injection.Code) []string {
	lines := slices.Clone(c.Commands)
	for i, part := range strings.Split(c.Text, `"`) {
		if i%2 == 1 && part != "" {
			lines = append(lines, part)
		}
	}
	return namedBy(lines)
}

// Running returns when the requests of a log inject code that starts a command.
func (s Step) Running(tool string) (Span, bool) {
	return s.span(spanRun + tool)
}

// carry reads the code each request of a log injects and writes the target of
// such a request readable, so its line reads as a line of a script. It returns
// each code once, the requests that carry one and the commands the codes start.
func carry(log *weblog.Log, t injection.Table, reasons weblog.Reasons) ([]sent, []carried, parse.Script) {
	// IIS and HTTP.sys each write a space of a path as +.
	plus := log.Format == weblog.FormatW3C || log.Format == weblog.FormatHTTPError
	var codes []sent
	var found []carried
	var script parse.Script
	at := map[string]int{}
	for i := range log.Requests {
		r := &log.Requests[i]
		if !t.Carries(r.Path) && !t.Carries(r.Query) {
			continue
		}
		// The server writes a space of the path as +; the query is decoded already.
		whole := r.Path
		if plus {
			whole = strings.ReplaceAll(whole, "+", " ")
		}
		if r.Query != "" {
			whole += "?" + r.Query
		}
		code, ok := t.Read(whole, false)
		if !ok {
			continue
		}
		// A request HTTP.sys refused stands as the log holds it: the server
		// read none of it, so its code started nothing.
		refused := reasons.Refused(*r)
		if !refused {
			r.Path, r.Query = t.Readable(r.Path, plus), t.Readable(r.Query, false)
		}
		n, known := at[key(code)]
		switch {
		case known:
		case len(codes) == MaxInjections:
			n = -1
		default:
			n = len(codes)
			at[key(code)] = n
			c := sent{code: code}
			c.code.Commands, c.tools, c.writes = started(code.Commands, r.Line, &parse.Script{})
			codes = append(codes, c)
		}
		if n >= 0 {
			codes[n].pages = listed(codes[n].pages, code.Page)
			// The commands of a code are those of the log from the first request the server read.
			if !refused && !codes[n].reached {
				codes[n].reached = true
				started(code.Commands, r.Line, &script)
			}
		}
		found = append(found, carried{request: i, code: n, refused: refused})
	}
	return codes, found, script
}

// started reads the command lines code starts as those of a script: the
// tools they run and the files they write. An encoded command is decoded,
// and what it holds joins the lines. Each command joins script at line.
func started(lines []string, line int, script *parse.Script) (all, tools, writes []string) {
	all = slices.Clone(lines)
	take := func(p parse.Script) {
		for _, c := range p.Commands {
			script.Commands = append(script.Commands, parse.Command{Line: line, Tool: c.Tool, Text: c.Text})
			if !slices.Contains(tools, c.Tool) {
				tools = append(tools, c.Tool)
			}
		}
		for _, x := range p.Transforms {
			script.Transforms = append(script.Transforms, parse.Transform{Line: line, Method: x.Method, Text: x.Text})
		}
		for _, w := range p.Writes {
			if !slices.Contains(writes, w) {
				writes = append(writes, w)
			}
		}
	}
	for _, text := range lines {
		take(parse.ExtractCommand(text))
	}
	hidden, _ := decodePayloads(strings.Join(lines, "\n"))
	take(hidden)
	for _, c := range hidden.Commands {
		if !slices.Contains(all, c.Text) {
			all = append(all, c.Text)
		}
	}
	return all, tools, writes
}

// hold reads the code a file that is no log holds: in the lines of its
// text, each written readable where it holds code, and in the strings a
// binary keeps. It returns the text to search and the codes, each once.
func hold(f evidence.File, text string, t injection.Table) (string, []injection.Code) {
	var codes []injection.Code
	take := func(c injection.Code) {
		if len(codes) < maxHeld && !slices.ContainsFunc(codes, func(have injection.Code) bool { return key(have) == key(c) }) {
			codes = append(codes, c)
		}
	}
	if text == "" {
		var readable []string
		for _, s := range f.Strings {
			if c, plus, ok := t.ReadQuoted(s); ok {
				take(c)
				readable = append(readable, t.Readable(s, plus))
			}
		}
		return strings.Join(readable, "\n"), codes
	}
	if !t.Carries(text) {
		return text, nil
	}
	var b strings.Builder
	for rest := text; rest != ""; {
		line, after, ended := strings.Cut(rest, "\n")
		if c, plus, ok := t.ReadQuoted(line); ok {
			take(c)
			line = t.Readable(line, plus)
		}
		b.WriteString(line)
		if ended {
			b.WriteByte('\n')
		}
		rest = after
	}
	return b.String(), codes
}

// readLog reads the activities the requests of a log show. A request the
// server refused before an application read it shows only the activities
// of such requests: what its target holds was asked for and not done.
func readLog(path string, log *weblog.Log, tables Tables) ([]activity.Hit, []int) {
	refused := func(r weblog.Request) bool { return tables.Reasons.Refused(r) }
	if !slices.ContainsFunc(log.Requests, refused) {
		return tables.Activities.ReadLines(path, log.Text())
	}
	of := tables.Activities.Refused()
	hits, lines := tables.Activities.ReadLines(path, log.TextOf(func(r weblog.Request) bool { return !refused(r) }))
	hits = slices.DeleteFunc(hits, func(hit activity.Hit) bool { return slices.Contains(of, hit.Name) })
	asked, _ := tables.Activities.ReadLines(path, log.TextOf(refused))
	for _, hit := range asked {
		if !slices.Contains(of, hit.Name) {
			continue
		}
		hits = append(hits, hit)
		for _, e := range hit.Evidence {
			lines = append(lines, e.Line)
		}
		lines = append(lines, hit.LastLine)
	}
	slices.Sort(lines)
	return hits, slices.Compact(lines)
}

// inject gives the step of a log the code its requests inject, each code
// once with the requests that carry it, and dates the commands it starts.
func (s *Step) inject(r *reading, tactics func(tool string) []string) {
	for _, c := range r.codes {
		s.Injections = append(s.Injections, Injection{
			Form: c.code.Form, Code: c.code.Text, Commands: c.code.Commands, Fed: c.code.Fed, Takes: c.code.Takes,
			Tools: c.tools, Pages: c.pages,
		})
	}
	for _, c := range r.carried {
		if c.code < 0 {
			s.Dropped++
			continue
		}
		req := r.log.Requests[c.request]
		in := &s.Injections[c.code]
		if c.refused {
			in.Refused++
			in.Reasons = listed(in.Reasons, req.Reason)
		} else {
			for _, tool := range r.codes[c.code].tools {
				s.widen(spanRun+tool, req.Time)
				for _, name := range tactics(tool) {
					s.widen(spanTactic+name, req.Time)
				}
			}
		}
		in.Clients = listed(in.Clients, req.Client)
		if req.Status != 0 && !slices.Contains(in.Statuses, req.Status) {
			in.Statuses = append(in.Statuses, req.Status)
			sort.Ints(in.Statuses)
		}
		in.Requests.take(s.File.Path, req)
	}
	for _, c := range s.Commands {
		s.stamp(r.log, c.Line)
	}
	sort.SliceStable(s.Injections, func(i, j int) bool {
		return earlier(first(s.Injections[i]), first(s.Injections[j]))
	})
}

// first is the earliest request that carries an injection.
func first(in Injection) Asked {
	if len(in.Requests.Kept) == 0 {
		return Asked{}
	}
	return in.Requests.Kept[0]
}

// listed adds a value to a list that holds each once, up to maxListed.
func listed(list []string, value string) []string {
	if value == "" || len(list) == maxListed || slices.Contains(list, value) {
		return list
	}
	return append(list, value)
}

// take counts a request and keeps it where it is among the earliest.
func (q *Requests) take(log string, r weblog.Request) {
	u := use{count: q.Count, first: q.First, last: q.Last, kept: q.Kept}
	u.take(log, r, nil)
	*q = Requests{Count: u.count, First: u.first, Last: u.last, Kept: u.kept}
}

// bound is what ties the code of the logs to the files: the files that hold
// each code, and the files the commands of each code name.
type bound struct {
	holders map[string][]int
	byName  map[string]*links
}

// bind finds the files that hold injected code and marks each file that
// injected code names: a request for it is then one that uses it.
func bind(steps []Step, read []reading, byName map[string]*links) bound {
	b := bound{holders: map[string][]int{}, byName: byName}
	for i, s := range steps {
		for _, h := range s.Holds {
			k := CodeKey(h.Form, h.Code)
			b.holders[k] = append(b.holders[k], i)
		}
	}
	for i := range read {
		for _, c := range read[i].codes {
			if !c.reached {
				continue
			}
			for _, name := range names(c.code) {
				if at, of := fit(name, byName); at >= 0 {
					of.marked = true
					for n := range of.files {
						if of.files[n].step == at {
							of.files[n].marked = true
						}
					}
				}
			}
		}
	}
	return b
}

// namedBy returns the words of command lines that are a path or a file name
// with an extension, each once, up to maxNames.
func namedBy(lines []string) []string {
	var names []string
	for _, line := range lines {
		for word := range strings.FieldsSeq(line) {
			word = strings.Trim(word, "\"'`;,()<>|&")
			if !strings.ContainsAny(word, `/\`) && !extended(word) || slices.Contains(names, word) {
				continue
			}
			if names = append(names, word); len(names) == maxNames {
				return names
			}
		}
	}
	return names
}

// fit returns the step of the one file a name fits best, and the files of
// its name; the step is -1 where the name fits none, or several equally.
func fit(name string, byName map[string]*links) (int, *links) {
	of := byName[strings.ToLower(parse.BaseName(name))]
	if of == nil {
		return -1, nil
	}
	parts := pathParts(name)
	best, tied, step := 0, false, -1
	for _, l := range of.files {
		run := trailing(parts, l.parts)
		if run < min(len(parts), len(l.parts)) {
			continue
		}
		switch {
		case run > best:
			best, step, tied = run, l.step, false
		case run == best:
			tied = true
		}
	}
	if best == 0 || tied {
		return -1, of
	}
	return step, of
}

// uses returns the steps of the files a request that injects a code uses
// beside those its path names: each file that holds the same code, and each
// file the code names.
func (b bound) uses(c sent) []int {
	if !c.reached {
		return nil
	}
	steps := slices.Clone(b.holders[key(c.code)])
	for _, name := range names(c.code) {
		if at, _ := fit(name, b.byName); at >= 0 && !slices.Contains(steps, at) {
			steps = append(steps, at)
		}
	}
	return steps
}

// settle names, on each injection of a log, the files that hold its code
// and the files its commands write, and gives the log those it writes.
func (b bound) settle(steps []Step, i int, codes []sent) {
	s := &steps[i]
	at := map[string]int{}
	for n, in := range s.Injections {
		at[CodeKey(in.Form, in.Code)] = n
	}
	for _, c := range codes {
		n, known := at[key(c.code)]
		if !known {
			continue
		}
		in := &s.Injections[n]
		for _, h := range b.holders[key(c.code)] {
			in.Held = appendOnce(in.Held, steps[h].File.Path)
		}
		if !c.reached {
			continue
		}
		for _, w := range c.writes {
			if to, _ := fit(w, b.byName); to >= 0 {
				in.Wrote = appendOnce(in.Wrote, steps[to].File.Path)
				s.Outputs = appendOnce(s.Outputs, steps[to].File.Path)
			}
		}
	}
	for n := range s.Injections {
		sort.Strings(s.Injections[n].Held)
		sort.Strings(s.Injections[n].Wrote)
	}
	sort.Strings(s.Outputs)
}

func appendOnce(list []string, value string) []string {
	if slices.Contains(list, value) {
		return list
	}
	return append(list, value)
}

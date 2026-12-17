// Package trace reconstructs the timeline of an AI agent's actions from
// the scripts and outputs in an evidence folder.
package trace

import (
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/get-sybers/slopmop/internal/activity"
	"github.com/get-sybers/slopmop/internal/evidence"
	"github.com/get-sybers/slopmop/internal/indicator"
	"github.com/get-sybers/slopmop/internal/injection"
	"github.com/get-sybers/slopmop/internal/intel"
	"github.com/get-sybers/slopmop/internal/parallel"
	"github.com/get-sybers/slopmop/internal/parse"
	"github.com/get-sybers/slopmop/internal/structured"
	"github.com/get-sybers/slopmop/internal/tactic"
	"github.com/get-sybers/slopmop/internal/tooling"
	"github.com/get-sybers/slopmop/internal/vars"
	"github.com/get-sybers/slopmop/internal/weblog"
)

// Step is one file placed in the timeline.
type Step struct {
	File       evidence.File
	Turn       int
	Tools      []string
	Tactics    []string
	Transforms []string
	Activities []activity.Hit
	// Commands holds the first command of each tool, as evidence of what ran.
	Commands   []parse.Command
	Outputs    []string
	Indicators int
	Matches    []indicator.Match
	IntelHits  []intel.Hit
	// Signed holds the addresses the file holds that sign known tools, and
	// Known the tools they show.
	Signed []Signature
	Known  []tooling.Tool
	// Log is the format of the web-server log the file is, read by its
	// requests; it is empty for any other file. Sent holds the requests of
	// a log whose user agent is the default of a known tool.
	Log  string
	Sent []Sent
	// Truncated says that a log holds more than weblog.MaxRequests requests.
	Truncated bool
	// Unread counts the requests of a log that are not read: their time is
	// outside the window of the run, or they have none.
	Unread int
	// Requests is how the requests of the logs among the evidence use the
	// file, and Asks names the files the requests of a log use.
	Requests Requests
	Asks     []string
	// Injections is the code the requests of a log inject, each code once in
	// the order of its first request, and Dropped how many requests carry a
	// code past the most a log keeps. Holds is the code any other file holds.
	Injections []Injection
	Dropped    int
	Holds      []Held
	// stamps holds the time of the request on each line the step of a log
	// keeps, spans when its requests show each thing, and held when they hold
	// each of Matches. began is the time of the first request of a log.
	stamps map[int]time.Time
	spans  map[string]Span
	held   []Span
	began  time.Time
}

// Time is when a step is placed in the timeline. A web-server log stands at
// the time of its first request, and at none where its requests give none:
// it takes no time from its file. Any other file stands at the time of the file.
func (s Step) Time() time.Time {
	if s.Log != "" {
		return s.began
	}
	return s.File.Time()
}

// FileTime is the time of the file, for what a step shows that has no time
// of its own. A web-server log has none: each of its requests is dated.
func (s Step) FileTime() time.Time {
	if s.Log != "" {
		return time.Time{}
	}
	return s.File.Time()
}

// Sent is a request whose user agent is the default of a known tool: the
// tool, the line of the request, its time and the request as its line.
type Sent struct {
	Tool string
	Line int
	At   time.Time
	Text string
}

// Signature is an address that signs a known tool, the first time a file
// holds it: its line and the text of the line, or neither where the text of
// the file is not read.
type Signature struct {
	Address string
	Line    int
	Text    string
}

// Timeline holds the ordered steps and any reconstruction gaps.
type Timeline struct {
	Steps []Step
}

// Tables holds the data tables a timeline is built with. Watchlist may be
// nil; when it is set, extracted indicators are matched against it.
type Tables struct {
	Tactics    tactic.Table
	Activities activity.Table
	Patterns   indicator.Table
	Formats    structured.Table
	Watchlist  *intel.Watchlist
	Tooling    tooling.Table
	// Fields reads the fields of a request a file reads by name. Named
	// reports whether a path names an intent; it may be nil.
	Fields vars.Fields
	Named  func(path string) bool
	// Injections reads the code a request injects into a page a server compiles.
	Injections injection.Table
	// Reasons says which requests of the error log of HTTP.sys it answered itself.
	Reasons weblog.Reasons
	// From and Until bound the time of the requests of a log that are read,
	// as they bound the time of a file; a zero time leaves that side open.
	From, Until time.Time
}

// Build reads the inventory result and produces a trace timeline. Each file
// is read apart from the others, on every processor; the order is that of time.
func Build(files []evidence.File, texts map[string]string, tables Tables) Timeline {
	return BuildWatched(files, texts, tables, nil)
}

// Passes returns how many times BuildWatched tells of a file: twice for
// each, and once more for each script.
func Passes(files []evidence.File) int {
	n := 2 * len(files)
	for _, f := range files {
		if f.Role == evidence.Script {
			n++
		}
	}
	return n
}

// BuildWatched is Build that tells watch of a file as each pass over it
// begins; what watch returns is called when the pass is done.
func BuildWatched(files []evidence.File, texts map[string]string, tables Tables, watch func(path string) (done func())) Timeline {
	if watch == nil {
		watch = func(string) func() { return func() {} }
	}
	ordered := sortByTime(files)
	// Each script is parsed once; the result serves both the step and the linking.
	scripts := make([]*parse.Script, len(ordered))
	parallel.Each(len(ordered), func(i int) {
		f := ordered[i]
		if f.Role != evidence.Script {
			return
		}
		defer watch(f.Path)()
		if text := texts[f.Path]; text != "" {
			p := parseScript(f, text)
			scripts[i] = &p
		}
	})
	parsed := map[string]parse.Script{}
	for i, f := range ordered {
		if scripts[i] != nil {
			parsed[f.Path] = *scripts[i]
		}
	}
	// A report is not a turn and links no output, so it stays out of the linking.
	read := make([]reading, len(ordered))
	parallel.Each(len(ordered), func(i int) {
		defer watch(ordered[i].Path)()
		read[i] = readFile(ordered[i], texts[ordered[i].Path], scripts[i], tables)
	})
	// A log stands where its first request does, which is known once it is read.
	ordered, scripts, read = placed(ordered, scripts, read)
	linked := linkOutputs(ordered, parsed)
	steps := make([]Step, len(ordered))
	turn := 0
	for i, f := range ordered {
		if f.Role == evidence.Script {
			turn++
		}
		steps[i] = Step{File: f, Turn: turn, Outputs: linked[f.Path]}
		if read[i].log != nil {
			steps[i].began = began(read[i].log)
		}
	}
	parallel.Each(len(ordered), func(i int) {
		defer watch(ordered[i].Path)()
		steps[i].fill(&read[i], tables)
	})
	tie(steps, read, texts, tables)
	return Timeline{Steps: steps}
}

// reading is one file as it is analysed: what it runs, and its text with
// what was decoded from it.
type reading struct {
	parsed *parse.Script
	text   string
	// asRead is how many bytes of the text are the file as it stands, where a line has its number.
	asRead int
	// log holds the requests of a web-server log, whose text is a line for
	// each, acts the lines of it that show an activity, and unread how many
	// of its requests the window of the run leaves out.
	log    *weblog.Log
	acts   []int
	unread int
	// codes are the codes the requests of a log inject, carried the requests
	// that carry one, and holds the code any other file holds.
	codes   []sent
	carried []carried
	holds   []Held
}

// IsWebLog reports whether a file is read as the requests of a web-server
// log: a file that is no script and whose text the reader of logs recognises.
func IsWebLog(f evidence.File, text string) bool {
	return f.Role != evidence.Script && text != "" && weblog.IsLog(text)
}

func readFile(f evidence.File, text string, script *parse.Script, tables Tables) reading {
	r := reading{parsed: script, text: text, asRead: len(text)}
	// A log is read by its requests alone: not as free text, a record of a sensor or a report.
	if f.Role != evidence.Script && text != "" {
		if log, ok := weblog.Read(text); ok {
			r.unread = window(&log, tables.From, tables.Until)
			var started parse.Script
			if r.codes, r.carried, started = carry(&log, tables.Injections, tables.Reasons); len(started.Commands) > 0 {
				r.parsed = &started
			}
			r.text, r.log = log.Text(), &log
			r.asRead = len(r.text)
			return r
		}
	}
	formats := tables.Formats
	if p, decoded, ok := parseReport(f, text, formats); ok {
		r.parsed, r.text, r.asRead = &p, decoded, 0
	}
	// A line that holds injected code is read with the code readable, and
	// the commands the code starts as those of the file.
	if f.Role != evidence.Script {
		var codes []injection.Code
		r.text, codes = hold(f, r.text, tables.Injections)
		r.asRead = min(r.asRead, len(r.text))
		var p parse.Script
		if r.parsed != nil {
			p = *r.parsed
		}
		for _, c := range codes {
			all, tools, _ := started(c.Commands, 0, &p)
			r.holds = append(r.holds, Held{Form: c.Form, Code: c.Text, Commands: all, Fed: c.Fed, Takes: c.Takes, Tools: tools, Page: c.Page})
		}
		if len(p.Commands) > 0 {
			r.parsed = &p
		}
	}
	// A .cmd file is an output by role, and is a batch file all the same.
	if r.parsed == nil && isBatch(f) && r.text != "" {
		p := parse.ExtractBatch(r.text)
		r.parsed = &p
	}
	// The commands an audit log records are read as those of a script are,
	// and stand in the text so that an activity is found in them.
	if run := audited(f, r.text); len(run) > 0 {
		var p parse.Script
		if r.parsed != nil {
			p = *r.parsed
		}
		for _, line := range run {
			c := parse.ExtractCommand(line)
			p.Commands = append(p.Commands[:len(p.Commands):len(p.Commands)], c.Commands...)
			p.Transforms = append(p.Transforms[:len(p.Transforms):len(p.Transforms)], c.Transforms...)
		}
		r.parsed = &p
		r.text += "\n" + strings.Join(run, "\n")
	}
	if hidden, extra := decodePayloads(r.text); extra != "" {
		var p parse.Script
		if r.parsed != nil {
			p = *r.parsed
		}
		p.Commands = append(p.Commands[:len(p.Commands):len(p.Commands)], hidden.Commands...)
		p.Transforms = append(p.Transforms[:len(p.Transforms):len(p.Transforms)], hidden.Transforms...)
		r.parsed = &p
		r.text += "\n" + extra
	}
	return r
}

// fill gives a step what its file shows.
func (s *Step) fill(r *reading, tables Tables) {
	if r.parsed != nil {
		s.Tools = uniqueTools(r.parsed.Commands)
		// A command injected code starts stands on the line of its request.
		s.Commands = firstCommands(r.parsed.Commands, s.File.Role == evidence.Script || r.log != nil)
		s.Tactics = classifyTools(s.Tools, tables.Tactics)
		s.Transforms = uniqueMethods(r.parsed.Transforms)
	}
	s.Holds = r.holds
	for _, a := range s.File.Addresses {
		s.Signed = append(s.Signed, Signature{Address: a})
	}
	var sent []tooling.Tool
	shown := map[int]bool{}
	if r.log != nil {
		s.Log, s.Truncated, s.Unread = r.log.Format, r.log.Truncated, r.unread
		s.inject(r, tables.Tactics.Tactics)
		sent = s.send(r.log, tables.Tooling, shown)
	}
	defer s.know(tables, r.text, sent)
	if r.text == "" {
		return
	}
	// An activity adds its tactics to those of the commands that ran.
	var lines []int
	if r.log != nil {
		s.Activities, lines = readLog(s.File.Path, r.log, tables)
	} else {
		s.Activities, lines = tables.Activities.ReadLines(s.File.Path, r.text)
	}
	numberLines(r.text, r.asRead, s.Activities, nil)
	for _, a := range s.Activities {
		for _, name := range a.Tactics {
			if !slices.Contains(s.Tactics, name) {
				s.Tactics = append(s.Tactics, name)
			}
		}
	}
	text, known := r.text, r.asRead
	var read func(weblog.Request) bool
	if r.log != nil {
		r.acts = lines
		s.date(r.log)
		for _, n := range lines {
			shown[n] = true
		}
		// A request that injects code shows something, refused or not.
		for _, c := range r.carried {
			shown[r.log.Requests[c.request].Line] = true
		}
		read = readable(r.log, shown)
		text = r.log.TextOf(read)
		known = len(text)
	}
	matches := tables.Patterns.Extract(text)
	numberLines(text, known, nil, matches)
	if r.log != nil {
		matches = agents(r.log, text, matches)
	}
	matches = s.sign(text, matches, tables.Tooling)
	s.Indicators = len(matches)
	s.Matches = matches
	if r.log != nil {
		s.hold(r.log, read)
		for _, sig := range s.Signed {
			s.stamp(r.log, sig.Line)
		}
	}
	if tables.Watchlist != nil {
		s.IntelHits = tables.Watchlist.Match(matches)
	}
}

// sign takes out of the matches the names a protocol writes as addresses and the
// addresses that sign known tools, keeping each address once, with the line it
// first stands on; what else a signing line of maxLine bytes or fewer names goes too.
func (s *Step) sign(text string, matches []indicator.Match, t tooling.Table) []indicator.Match {
	first := slices.Clone(matches)
	sort.SliceStable(first, func(i, j int) bool { return first[i].Start < first[j].Start })
	type span struct{ start, end int }
	var taken []span
	for _, m := range first {
		switch {
		case t.Named(m.Value):
			taken = append(taken, span{m.Start, m.Start + len(m.Value)})
			continue
		case !t.Signs(m.Value):
			continue
		}
		start, end := lineBounds(text, m.Start)
		if end-start > maxLine {
			start, end = m.Start, m.Start+len(m.Value)
		}
		taken = append(taken, span{start, end})
		address := strings.ToLower(m.Value)
		if slices.ContainsFunc(s.Signed, func(sig Signature) bool { return sig.Address == address }) {
			continue
		}
		s.Signed = append(s.Signed, Signature{Address: address, Line: m.Line, Text: lineAt(text, m.Start)})
	}
	return slices.DeleteFunc(matches, func(m indicator.Match) bool {
		return slices.ContainsFunc(taken, func(sp span) bool { return sp.start <= m.Start && m.Start+len(m.Value) <= sp.end })
	})
}

// maxSent is how many requests of a log a known tool keeps as evidence.
const maxSent = 24

// send reads the user agent of every request of a log. A request whose user
// agent is the default of a known tool records that the tool ran against the
// server, and shows its line. It returns the tools in the order it meets them.
func (s *Step) send(log *weblog.Log, t tooling.Table, shown map[int]bool) []tooling.Tool {
	of := map[string][]tooling.Tool{}
	kept := map[string]int{}
	var tools []tooling.Tool
	for _, r := range log.Requests {
		found, read := of[r.Agent]
		if !read {
			found = t.OfAgent(r.Agent)
			of[r.Agent] = found
		}
		if len(found) > 0 {
			shown[r.Line] = true
		}
		for _, tool := range found {
			if kept[tool.Name] == 0 {
				tools = append(tools, tool)
			}
			if kept[tool.Name] < maxSent {
				s.Sent = append(s.Sent, Sent{Tool: tool.Name, Line: r.Line, At: r.Time, Text: shortened(r.String())})
			}
			kept[tool.Name]++
			s.widen(spanTool+tool.Name, r.Time)
		}
	}
	return tools
}

// readable says which requests of a log are read for indicators: every
// request of a client one of whose requests shows something. The requests of
// any other client are those of visitors, and are read for none.
func readable(log *weblog.Log, shown map[int]bool) func(weblog.Request) bool {
	clients := map[string]bool{}
	for _, r := range log.Requests {
		if shown[r.Line] && r.Client != "" {
			clients[r.Client] = true
		}
	}
	return func(r weblog.Request) bool {
		return shown[r.Line] || r.Client != "" && clients[r.Client]
	}
}

// agents adds to the indicators of a log the user agent of each request its
// text holds, cut to maxLine bytes as evidence is: what a client says of
// itself is read for nothing else.
func agents(log *weblog.Log, text string, matches []indicator.Match) []indicator.Match {
	ends := map[int]int{}
	for line, at := 1, 0; at < len(text); line++ {
		n := strings.IndexByte(text[at:], '\n')
		if n < 0 {
			n = len(text) - at
		}
		if n > 0 {
			ends[line] = at + n
		}
		at += n + 1
	}
	seen := map[string]bool{}
	for _, m := range matches {
		seen[m.Value] = true
	}
	for _, r := range log.Requests {
		end, read := ends[r.Line]
		agent := shortened(r.Agent)
		if !read || agent == "" || seen[agent] {
			continue
		}
		seen[agent] = true
		matches = append(matches, indicator.Match{Type: UserAgent, Value: agent, Start: end, Line: r.Line})
	}
	sort.SliceStable(matches, func(i, j int) bool { return matches[i].Start < matches[j].Start })
	return matches
}

// UserAgent is the type of indicator a user agent of a log is; it is a
// name of indicators.json, and command checks that it stays one.
const UserAgent = "UserAgent"

// know names the tools the signatures and the user agents of a log show. An
// output a tool printed records its run, as a log of its requests does: the
// command of the tool joins those of the file, with the line that shows it.
func (s *Step) know(tables Tables, text string, sent []tooling.Tool) {
	if len(s.Signed) == 0 && len(sent) == 0 {
		return
	}
	addresses := make([]string, len(s.Signed))
	for i, sig := range s.Signed {
		addresses[i] = sig.Address
	}
	var lower string
	names := func(tool string) bool {
		if lower == "" {
			lower = strings.ToLower(text)
		}
		return text != "" && strings.Contains(lower, strings.ToLower(tool))
	}
	s.Known = inOrder(tables.Tooling, tables.Tooling.Of(addresses, names), sent)
	if (s.File.Role != evidence.Output && s.Log == "") || s.File.Note != "" {
		return
	}
	for _, tool := range s.Known {
		if tool.Command == "" || slices.Contains(s.Tools, tool.Command) {
			continue
		}
		s.Tools = append(s.Tools, tool.Command)
		sent, dated := s.Sending(tool.Name)
		for _, name := range tables.Tactics.Tactics(tool.Command) {
			if !slices.Contains(s.Tactics, name) {
				s.Tactics = append(s.Tactics, name)
			}
			if dated {
				s.widen(spanTactic+name, sent.First)
				s.widen(spanTactic+name, sent.Last)
			}
		}
		if c, ok := s.shows(tool); ok {
			s.Commands = append(s.Commands, c)
		}
	}
}

// shows returns the first line that shows a known tool: one that holds an
// address that signs it, or else a request it sent.
func (s *Step) shows(tool tooling.Tool) (parse.Command, bool) {
	for _, sig := range s.Signed {
		if slices.Contains(tool.Addresses, sig.Address) {
			return parse.Command{Tool: tool.Command, Line: sig.Line, Text: sig.Text}, true
		}
	}
	for _, r := range s.Sent {
		if r.Tool == tool.Name {
			return parse.Command{Tool: tool.Command, Line: r.Line, Text: r.Text}, true
		}
	}
	return parse.Command{}, false
}

// inOrder joins the tools of the addresses and of the user agents, each
// once, in the order of the table.
func inOrder(t tooling.Table, signed, sent []tooling.Tool) []tooling.Tool {
	if len(sent) == 0 {
		return signed
	}
	known := slices.Clone(signed)
	for _, tool := range sent {
		if !slices.ContainsFunc(known, func(k tooling.Tool) bool { return k.Name == tool.Name }) {
			known = append(known, tool)
		}
	}
	order := map[string]int{}
	for i, tool := range t.Tools() {
		order[tool.Name] = i
	}
	slices.SortStableFunc(known, func(a, b tooling.Tool) int { return order[a.Name] - order[b.Name] })
	return known
}

// maxLine is how many bytes of a line a signature keeps.
const maxLine = 200

// lineBounds returns where the line of a text that holds an offset begins and ends.
func lineBounds(text string, at int) (start, end int) {
	start, end = strings.LastIndexByte(text[:at], '\n')+1, len(text)
	if i := strings.IndexByte(text[at:], '\n'); i >= 0 {
		end = at + i
	}
	return start, end
}

// lineAt returns the line of a text that holds an offset, trimmed and cut to
// maxLine bytes, never inside a rune.
func lineAt(text string, at int) string {
	start, end := lineBounds(text, at)
	return shortened(strings.TrimSpace(text[start:end]))
}

// shortened cuts a line to maxLine bytes, never inside a rune.
func shortened(line string) string {
	if len(line) <= maxLine {
		return line
	}
	cut := maxLine - len("...")
	for cut > 0 && !utf8.RuneStart(line[cut]) {
		cut--
	}
	return line[:cut] + "..."
}

// numberLines keeps a line number only where it is a line of the file: the
// first known bytes of text. A decoded report and a decoded payload have no
// lines of the file, so what is found in them carries line 0.
func numberLines(text string, known int, hits []activity.Hit, matches []indicator.Match) {
	lines := strings.Count(text[:known], "\n") + 1
	for _, h := range hits {
		for i := range h.Evidence {
			if known == 0 || h.Evidence[i].Line > lines {
				h.Evidence[i].Line, h.Evidence[i].Last = 0, 0
			}
			// A command that runs on past the file ends on its last line.
			h.Evidence[i].Last = min(h.Evidence[i].Last, lines)
		}
	}
	if len(matches) == 0 || known == 0 {
		return
	}
	order := make([]int, len(matches))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool { return matches[order[a]].Start < matches[order[b]].Start })
	line, counted := 1, 0
	for _, i := range order {
		start := matches[i].Start
		if start >= known {
			break
		}
		line += strings.Count(text[counted:start], "\n")
		counted = start
		matches[i].Line = line
	}
}

// maxCommands is how many commands a step keeps as evidence.
const maxCommands = 40

// firstCommands returns the first command of each tool, with its line when
// the file is a script: a command read out of a report has no line of the file.
func firstCommands(cmds []parse.Command, numbered bool) []parse.Command {
	seen := map[string]bool{}
	var first []parse.Command
	for _, c := range cmds {
		if seen[c.Tool] || len(first) == maxCommands {
			continue
		}
		seen[c.Tool] = true
		if !numbered {
			c.Line = 0
		}
		first = append(first, c)
	}
	return first
}

// window leaves a log the requests whose time is from one instant until
// another, both counted in, and returns how many it took out. A zero instant
// leaves that side open, and a request with no time is in no window.
func window(log *weblog.Log, from, until time.Time) int {
	if from.IsZero() && until.IsZero() {
		return 0
	}
	all := len(log.Requests)
	log.Requests = slices.DeleteFunc(log.Requests, func(r weblog.Request) bool {
		return r.Time.IsZero() || !from.IsZero() && r.Time.Before(from) || !until.IsZero() && r.Time.After(until)
	})
	return all - len(log.Requests)
}

// began is the time of the earliest request of a log, and the zero time
// where no request gives one.
func began(log *weblog.Log) time.Time {
	var first time.Time
	for _, r := range log.Requests {
		if !r.Time.IsZero() && (first.IsZero() || r.Time.Before(first)) {
			first = r.Time
		}
	}
	return first
}

// placed orders the files as they stand in the timeline: a web-server log by
// its first request, any other file by its own time, and then by path.
func placed(files []evidence.File, scripts []*parse.Script, read []reading) ([]evidence.File, []*parse.Script, []reading) {
	at := make([]time.Time, len(files))
	order := make([]int, len(files))
	for i, f := range files {
		order[i], at[i] = i, f.Time()
		if read[i].log != nil {
			at[i] = began(read[i].log)
		}
	}
	sort.SliceStable(order, func(a, b int) bool {
		x, y := order[a], order[b]
		if !at[x].Equal(at[y]) {
			return at[x].Before(at[y])
		}
		return files[x].Path < files[y].Path
	})
	f, s, r := make([]evidence.File, len(order)), make([]*parse.Script, len(order)), make([]reading, len(order))
	for to, from := range order {
		f[to], s[to], r[to] = files[from], scripts[from], read[from]
	}
	return f, s, r
}

func sortByTime(files []evidence.File) []evidence.File {
	sorted := make([]evidence.File, len(files))
	copy(sorted, files)
	sort.SliceStable(sorted, func(i, j int) bool {
		ti := sorted[i].Time()
		tj := sorted[j].Time()
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return sorted[i].Path < sorted[j].Path
	})
	return sorted
}

// payloadDepth is how many layers of encoding are read: a payload may
// itself carry an encoded command.
const payloadDepth = 2

// audited returns the commands a file that is no script records as an audit
// log of Linux or a trace of system calls does. A script that quotes such a
// record ran none of them.
func audited(f evidence.File, text string) []string {
	if f.Role == evidence.Script {
		return nil
	}
	return append(parse.Audited(text), parse.Traced(text)...)
}

// decodePayloads reads what a text carries encoded. It returns the commands
// of the PowerShell payloads and the text of every payload, so that the
// activities and indicators inside them are found too. Nothing is run.
func decodePayloads(text string) (parse.Script, string) {
	var hidden parse.Script
	var extra []string
	layer := []string{text}
	for depth := 0; depth < payloadDepth && len(layer) > 0; depth++ {
		var next []string
		for _, t := range layer {
			for _, p := range parse.Decoded(t) {
				extra = append(extra, p.Text)
				next = append(next, p.Text)
				var s parse.Script
				switch p.Shell {
				case parse.PowerShell:
					s = parse.ExtractPowerShell(p.Text)
				case parse.POSIX:
					s = parse.ExtractBash(p.Text)
				}
				hidden.Commands = append(hidden.Commands, s.Commands...)
				hidden.Transforms = append(hidden.Transforms, s.Transforms...)
			}
		}
		layer = next
	}
	return hidden, strings.Join(extra, "\n")
}

func parseScript(f evidence.File, text string) parse.Script {
	if isPowerShell(f) {
		return parse.ExtractPowerShell(text)
	}
	if isBatch(f) {
		return parse.ExtractBatch(text)
	}
	if isPython(f, text) {
		return parse.ExtractPython(text)
	}
	return parse.ExtractBash(text)
}

// parseReport decodes a structured file that is not a script. It returns
// the commands the report records and the decoded text to search for
// indicators; ok is false when the file has no format or is malformed.
func parseReport(f evidence.File, text string, formats structured.Table) (parse.Script, string, bool) {
	format, known := formats.Classify(f.Path)
	if !known || f.Role == evidence.Script || text == "" {
		return parse.Script{}, "", false
	}
	report, err := formats.Extract(format, text)
	if err != nil {
		return parse.Script{}, "", false
	}
	var s parse.Script
	for _, c := range report.Commands {
		p := parse.ExtractCommand(c)
		s.Commands = append(s.Commands, p.Commands...)
		s.Transforms = append(s.Transforms, p.Transforms...)
	}
	return s, strings.Join(report.Values, "\n"), true
}

func isBatch(f evidence.File) bool {
	lower := strings.ToLower(f.Path)
	return strings.HasSuffix(lower, ".bat") || strings.HasSuffix(lower, ".cmd")
}

func isPowerShell(f evidence.File) bool {
	lower := strings.ToLower(f.Path)
	return strings.HasSuffix(lower, ".ps1") || strings.HasSuffix(lower, ".psm1")
}

func isPython(f evidence.File, text string) bool {
	if strings.HasSuffix(strings.ToLower(f.Path), ".py") {
		return true
	}
	first, _, _ := strings.Cut(text, "\n")
	return strings.HasPrefix(first, "#!") && strings.Contains(first, "python")
}

func uniqueTools(cmds []parse.Command) []string {
	seen := map[string]bool{}
	var tools []string
	for _, c := range cmds {
		if !seen[c.Tool] {
			seen[c.Tool] = true
			tools = append(tools, c.Tool)
		}
	}
	return tools
}

func uniqueMethods(xforms []parse.Transform) []string {
	seen := map[string]bool{}
	var methods []string
	for _, x := range xforms {
		if !seen[x.Method] {
			seen[x.Method] = true
			methods = append(methods, x.Method)
		}
	}
	return methods
}

func classifyTools(tools []string, t tactic.Table) []string {
	seen := map[string]bool{}
	var tactics []string
	for _, tool := range tools {
		for _, tac := range t.Tactics(tool) {
			if !seen[tac] {
				seen[tac] = true
				tactics = append(tactics, tac)
			}
		}
	}
	return tactics
}

// linkOutputs maps each script to the evidence files it writes. A write
// path seldom equals an evidence path ("./out.txt", "C:\\loot\\out.txt"), so
// the two are compared by base name. The links hold evidence paths.
func linkOutputs(ordered []evidence.File, parsed map[string]parse.Script) map[string][]string {
	known := map[string][]string{}
	for _, o := range ordered {
		name := parse.BaseName(o.Path)
		known[name] = append(known[name], o.Path)
	}
	links := map[string][]string{}
	for _, f := range ordered {
		p, ok := parsed[f.Path]
		if !ok {
			continue
		}
		seen := map[string]bool{}
		for _, w := range p.Writes {
			for _, path := range known[parse.BaseName(w)] {
				if path == f.Path || seen[path] {
					continue
				}
				seen[path] = true
				links[f.Path] = append(links[f.Path], path)
			}
		}
	}
	return links
}

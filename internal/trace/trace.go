// Package trace reconstructs the timeline of an AI agent's actions from
// the scripts and outputs in an evidence folder.
package trace

import (
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/get-sybers/slopmop/internal/activity"
	"github.com/get-sybers/slopmop/internal/evidence"
	"github.com/get-sybers/slopmop/internal/indicator"
	"github.com/get-sybers/slopmop/internal/intel"
	"github.com/get-sybers/slopmop/internal/parallel"
	"github.com/get-sybers/slopmop/internal/parse"
	"github.com/get-sybers/slopmop/internal/structured"
	"github.com/get-sybers/slopmop/internal/tactic"
	"github.com/get-sybers/slopmop/internal/tooling"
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
	linked := linkOutputs(ordered, parsed)
	// A report is not a turn and links no output, so it stays out of the linking.
	read := make([]reading, len(ordered))
	parallel.Each(len(ordered), func(i int) {
		defer watch(ordered[i].Path)()
		read[i] = readFile(ordered[i], texts[ordered[i].Path], scripts[i], tables.Formats)
	})
	steps := make([]Step, len(ordered))
	turn := 0
	for i, f := range ordered {
		if f.Role == evidence.Script {
			turn++
		}
		steps[i] = Step{File: f, Turn: turn, Outputs: linked[f.Path]}
	}
	parallel.Each(len(ordered), func(i int) {
		defer watch(ordered[i].Path)()
		steps[i].fill(read[i], tables)
	})
	return Timeline{Steps: steps}
}

// reading is one file as it is analysed: what it runs, and its text with
// what was decoded from it.
type reading struct {
	parsed *parse.Script
	text   string
	// asRead is how many bytes of the text are the file as it stands, where a line has its number.
	asRead int
}

func readFile(f evidence.File, text string, script *parse.Script, formats structured.Table) reading {
	r := reading{parsed: script, text: text, asRead: len(text)}
	if p, decoded, ok := parseReport(f, text, formats); ok {
		r.parsed, r.text, r.asRead = &p, decoded, 0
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
func (s *Step) fill(r reading, tables Tables) {
	if r.parsed != nil {
		s.Tools = uniqueTools(r.parsed.Commands)
		s.Commands = firstCommands(r.parsed.Commands, s.File.Role == evidence.Script)
		s.Tactics = classifyTools(s.Tools, tables.Tactics)
		s.Transforms = uniqueMethods(r.parsed.Transforms)
	}
	for _, a := range s.File.Addresses {
		s.Signed = append(s.Signed, Signature{Address: a})
	}
	defer s.know(tables, r.text)
	if r.text == "" {
		return
	}
	// An activity adds its tactics to those of the commands that ran.
	s.Activities = tables.Activities.DetectFile(s.File.Path, r.text)
	numberLines(r.text, r.asRead, s.Activities, nil)
	for _, a := range s.Activities {
		for _, name := range a.Tactics {
			if !slices.Contains(s.Tactics, name) {
				s.Tactics = append(s.Tactics, name)
			}
		}
	}
	matches := tables.Patterns.Extract(r.text)
	numberLines(r.text, r.asRead, nil, matches)
	matches = s.sign(r.text, matches, tables.Tooling)
	s.Indicators = len(matches)
	s.Matches = matches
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

// know names the tools the signatures show, telling two an address shares apart
// by the names the text holds. An output a tool printed records its run, so the
// command of the tool joins those of the file, with the line that shows it.
func (s *Step) know(tables Tables, text string) {
	if len(s.Signed) == 0 {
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
	s.Known = tables.Tooling.Of(addresses, names)
	if s.File.Role != evidence.Output || s.File.Note != "" {
		return
	}
	for _, tool := range s.Known {
		if tool.Command == "" || slices.Contains(s.Tools, tool.Command) {
			continue
		}
		s.Tools = append(s.Tools, tool.Command)
		for _, name := range tables.Tactics.Tactics(tool.Command) {
			if !slices.Contains(s.Tactics, name) {
				s.Tactics = append(s.Tactics, name)
			}
		}
		for _, sig := range s.Signed {
			if slices.Contains(tool.Addresses, sig.Address) {
				s.Commands = append(s.Commands, parse.Command{Tool: tool.Command, Line: sig.Line, Text: sig.Text})
				break
			}
		}
	}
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
	line := strings.TrimSpace(text[start:end])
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
	format, known := formats.Detect(f.Path)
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

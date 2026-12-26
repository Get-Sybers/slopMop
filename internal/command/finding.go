package command

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/get-sybers/slopmop/internal/activity"
	"github.com/get-sybers/slopmop/internal/indicator"
	"github.com/get-sybers/slopmop/internal/render"
	"github.com/get-sybers/slopmop/internal/store"
	"github.com/get-sybers/slopmop/internal/tactic"
	"github.com/get-sybers/slopmop/internal/tooling"
	"github.com/get-sybers/slopmop/internal/trace"
)

const (
	kindActivity  = "activity"
	kindIndicator = "indicator"
	kindInjected  = "injected"
	kindTactic    = "tactic"
	kindTool      = "tool"
)

// The labels of what injected code names: who sent it, what it starts and
// the page it is compiled as, each in the column of its label.
const (
	labelClient  = "asked by"
	labelCommand = "command"
	labelFile    = "file"
)

// What a known tool is: made to attack, or grey, made for administrators and
// users and used by attackers too.
const (
	toolAttack = "attack"
	toolGrey   = "grey"
)

// finding is one thing the trace shows: an activity, a distinct indicator
// value, a tactic cluster, or a known tool.
type finding struct {
	kind         string
	label        string
	severity     tactic.Severity
	tactics      []string
	indicator    string
	files        []string
	attributions []string
	// tool says what a known tool is, attack or grey; it is empty on any other finding.
	tool string
	// code is injected code made readable, and requests how many requests
	// of the logs carry it; any other finding has neither.
	code     string
	requests int
	// refused is how many of those requests HTTP.sys answered itself, and
	// reasons the reasons it gave.
	refused int
	reasons []string
	// runs are the command lines injected code starts as far as it writes
	// them, fed where each line it does not write comes from, and reads the
	// fields of the request it reads.
	runs, fed, reads []string
	// pages are the pages the code is compiled as, held the files that hold
	// it and wrote the files among the evidence that its commands write.
	pages, held, wrote []string
	// inFiles and inHeld remember what files and held hold.
	inFiles, inHeld members
	// readBack are the requests that use a file the code wrote and do not
	// carry the code: those that fetched what a command put out.
	readBack []dated
	// attack and atlas are technique identifiers on an activity and tactic
	// identifiers on a tactic.
	attack []string
	atlas  []string
	// first and last are the times of the earliest and the latest file that
	// shows it, or of the requests that show it in a web-server log; both are
	// zero when nothing that shows it has a time.
	first, last time.Time
	// evidence holds the lines that show an activity.
	evidence []dated
	// targets name what those lines act on, each with its kind.
	targets []string
	// named holds what the lines of an activity act on and hold, by the
	// column that lists it. An indicator names itself and holds none.
	named map[string][]string
}

// dated is one line of evidence and its time: that of its file, or that of
// the request where the line is a request of a web-server log.
type dated struct {
	cited
	at time.Time
}

// lineTime is the time of a line of evidence a step keeps: of a request of
// a web-server log, the time the log gives it or none; of a line of any
// other file, the time of the file.
func lineTime(s trace.Step, line int) time.Time {
	if at, is := s.At(line); is {
		return at
	}
	return s.FileTime()
}

// shown widens the period of a finding by what a step shows: by the times of
// the requests that show it in a log, and else by the time the file gives.
func (f *finding) shown(of trace.Span, dated bool, file time.Time) {
	if !dated {
		f.seen(file)
		return
	}
	f.seen(of.First)
	f.seen(of.Last)
}

// seen widens the period of a finding to hold the time of a file that shows it.
func (f *finding) seen(at time.Time) {
	if at.IsZero() {
		return
	}
	if f.first.IsZero() || at.Before(f.first) {
		f.first = at
	}
	if at.After(f.last) {
		f.last = at
	}
}

// reached reports injected code the server read: a request HTTP.sys did not
// refuse carries it, or a file holds it.
func (f finding) reached() bool {
	return f.kind == kindInjected && (f.requests > f.refused || len(f.held) > 0)
}

// mitre joins the identifiers of a finding, those of ATT&CK first.
func (f finding) mitre() string {
	return strings.Join(append(slices.Clone(f.attack), f.atlas...), ", ")
}

// lines writes each line of evidence with where it stands.
func (f finding) lines() []string {
	lines := make([]string, len(f.evidence))
	for i, e := range f.evidence {
		lines[i] = e.String()
	}
	return lines
}

// listFindings aggregates the timeline: one finding per activity, tactic,
// known tool and injected code, most severe first. Those of the indicators
// are not among them: indicatorFindings reads them out of the database.
func (p pipeline) listFindings(a analysis) []finding {
	tactics := p.tactics
	byActivity := map[string]*finding{}
	byTactic := map[string]*finding{}
	byTool := map[string]*finding{}
	var order []*finding
	files := seenFiles{}
	for _, s := range a.timeline.Steps {
		path, at := s.File.Path, s.FileTime()
		for _, hit := range s.Activities {
			f, ok := byActivity[hit.Name]
			if !ok {
				f = &finding{
					kind: kindActivity, label: hit.Name, tactics: slices.Clone(hit.Tactics),
					attack: hit.Attack, atlas: p.atlasOf(hit),
				}
				byActivity[hit.Name] = f
				order = append(order, f)
			}
			if files.fresh("a\x00"+hit.Name, path) {
				f.files = append(f.files, path)
			}
			span, dated := s.Showing(hit.Name)
			f.shown(span, dated, at)
		}
		// A tactic is of every file that shows it, a script or what a script
		// wrote: the timeline gives an intent the tactics of all its files.
		for _, name := range s.Tactics {
			f, ok := byTactic[name]
			if !ok {
				f = &finding{
					kind: kindTactic, label: kindTactic, tactics: []string{name},
					attack: []string{tactics.Attack(name)}, atlas: []string{tactics.Atlas(name)},
				}
				byTactic[name] = f
				order = append(order, f)
			}
			if files.fresh("t\x00"+name, path) {
				f.files = append(f.files, path)
			}
			span, dated := s.During(name)
			f.shown(span, dated, at)
		}
		for _, tool := range s.Known {
			f, ok := byTool[tool.Name]
			if !ok {
				f = p.toolFinding(tool)
				byTool[tool.Name] = f
				order = append(order, f)
			}
			f.files = append(f.files, path)
			span, dated := s.Sending(tool.Name)
			f.shown(span, dated, at)
			for _, line := range signedLines(s, tool) {
				if len(f.evidence) < maxCited {
					f.evidence = append(f.evidence, line)
				}
			}
		}
	}
	order = append(order, p.listInjected(a.timeline.Steps)...)
	kept(a.timeline.Steps, func(s trace.Step, hit activity.Hit, n int) {
		f, line := byActivity[hit.Name], a.cited(s.File.Path, hit.Evidence[n])
		f.evidence = append(f.evidence, dated{cited: line, at: lineTime(s, hit.Evidence[n].Line)})
		f.targets = appendUnique(f.targets, line.targets()...)
		p.entities.file(f, a.named[evidenceAt{s.File.Path, hit.Name, n}])
	})
	findings := make([]finding, len(order))
	for i, f := range order {
		sort.Strings(f.tactics)
		sort.Strings(f.files)
		sort.Strings(f.attributions)
		f.severity = severityOf(*f, tactics)
		findings[i] = *f
	}
	sort.SliceStable(findings, func(i, j int) bool {
		x, y := findings[i], findings[j]
		if x.severity != y.severity {
			return x.severity.Rank() > y.severity.Rank()
		}
		if x.kind != y.kind {
			return x.kind < y.kind
		}
		if x.label != y.label {
			return x.label < y.label
		}
		// Injected code stands in the order it was first sent.
		if x.kind == kindInjected && !x.first.Equal(y.first) {
			return !x.first.IsZero() && (y.first.IsZero() || x.first.Before(y.first))
		}
		if x.code != y.code {
			return x.code < y.code
		}
		return strings.Join(x.tactics, ",") < strings.Join(y.tactics, ",")
	})
	return findings
}

// holder is a file as an indicator it holds is dated and filed by it: its
// path, its time and the tactics it shows, its own and those of the scripts
// that write it.
type holder struct {
	path    string
	at      time.Time
	tactics []string
}

// holders gives each file of the timeline by its place in the database.
func (a analysis) holders() map[int64]holder {
	// An output inherits the tactics of the scripts that write it.
	inherited := map[string][]string{}
	for _, s := range a.timeline.Steps {
		for _, out := range s.Outputs {
			inherited[out] = append(inherited[out], s.Tactics...)
		}
	}
	by := make(map[int64]holder, len(a.timeline.Steps))
	for _, s := range a.timeline.Steps {
		path := s.File.Path
		by[a.stored.ids[path]] = holder{path: path, at: s.FileTime(), tactics: appendUnique(slices.Clone(s.Tactics), inherited[path]...)}
	}
	return by
}

// indicatorFindings calls visit with the finding of each different indicator,
// by its type and then its value: the files that hold it, their tactics and
// when it is held. It is read out of the database one at a time, and no list is made.
func (p pipeline) indicatorFindings(a analysis, visit func(finding) error) error {
	if a.stored == nil || a.stored.db == nil {
		return nil
	}
	by := a.holders()
	return a.stored.db.EachValue(func(typ, value string, held []store.Holding) error {
		f := finding{kind: kindIndicator, label: typ, indicator: value}
		if a.watchlist != nil {
			for _, hit := range a.watchlist.Match([]indicator.Match{{Type: typ, Value: value}}) {
				f.attributions = appendUnique(f.attributions, hit.Attribution)
			}
		}
		for i, h := range held {
			file := by[h.File]
			if i == 0 || held[i-1].File != h.File {
				f.files = append(f.files, file.path)
				f.tactics = appendUnique(f.tactics, file.tactics...)
			}
			// A log dates what its requests hold; any other file dates it by its own time.
			if h.First.IsZero() {
				f.seen(file.at)
			} else {
				f.seen(h.First)
				f.seen(h.Last)
			}
		}
		sort.Strings(f.tactics)
		sort.Strings(f.files)
		sort.Strings(f.attributions)
		f.severity = severityOf(f, p.tactics)
		return visit(f)
	})
}

// toolFinding is the finding of a known tool, before any file shows it: the
// tactics its command is filed under, and its identifier among the software of ATT&CK.
func (p pipeline) toolFinding(tool tooling.Tool) *finding {
	f := &finding{kind: kindTool, label: tool.Name, tool: toolAttack}
	if tool.Grey {
		f.tool = toolGrey
	}
	if tool.Command != "" {
		f.tactics = p.tactics.Tactics(tool.Command)
	}
	if tool.Software != "" {
		f.attack = []string{tool.Software}
	}
	return f
}

// signedLines quotes each line of a step that holds an address that signs a
// tool, or the addresses of a file whose text is not read; then each request
// of a log the tool sent. A line of a log has the time of its request.
func signedLines(s trace.Step, tool tooling.Tool) []dated {
	path := s.File.Path
	var lines []dated
	var bare []string
	for _, sig := range s.Signed {
		switch {
		case !slices.Contains(tool.Addresses, sig.Address):
		case sig.Text == "":
			bare = append(bare, sig.Address)
		default:
			lines = append(lines, dated{cited{cite: cite{path, sig.Line}, text: sig.Text, command: sig.Text}, lineTime(s, sig.Line)})
		}
	}
	if len(bare) > 0 {
		text := strings.Join(bare, ", ")
		lines = append(lines, dated{cited{cite: cite{path, 0}, text: text, command: text}, s.FileTime()})
	}
	for _, r := range s.Sent {
		if r.Tool == tool.Name {
			lines = append(lines, dated{cited{cite: cite{path, r.Line}, text: r.Text, command: r.Text}, r.At})
		}
	}
	return lines
}

// severityOf is the highest severity among a finding's tactics. A watchlist
// match is high whatever the tactic; a tool made to attack and injected code
// the server read are medium at least.
func severityOf(f finding, tactics tactic.Table) tactic.Severity {
	if len(f.attributions) > 0 {
		return tactic.High
	}
	severity := tactic.Low
	if f.tool == toolAttack || f.reached() {
		severity = tactic.Medium
	}
	for _, name := range f.tactics {
		if s := tactics.Severity(name); s.Rank() > severity.Rank() {
			severity = s
		}
	}
	return severity
}

func appendUnique(list []string, items ...string) []string {
	for _, item := range items {
		found := false
		for _, have := range list {
			if have == item {
				found = true
				break
			}
		}
		if !found {
			list = append(list, item)
		}
	}
	return list
}

// seenFiles remembers which files already name each key, so a list that grows
// with the timeline is not scanned on every file: over thousands of files that
// scan is quadratic. The caller keeps the order by appending only when fresh.
type seenFiles map[string]map[string]bool

func (s seenFiles) fresh(key, file string) bool {
	paths := s[key]
	if paths == nil {
		paths = map[string]bool{}
		s[key] = paths
	}
	if paths[file] {
		return false
	}
	paths[file] = true
	return true
}

// when is an instant, or the value that does not apply when there is none.
func when(at time.Time) render.Value {
	if at.IsZero() {
		return render.NotApplicable()
	}
	return render.Time(at)
}

// findingRow writes a finding as a row. named says which columns list what
// it names, which the row holds beside the columns of every finding.
func findingRow(f finding, named entities, columns []render.Column) ([]render.Value, error) {
	list := func(items []string) render.Value {
		if len(items) == 0 {
			return render.NotApplicable()
		}
		return render.Text(strings.Join(items, ", "))
	}
	cells := map[string]render.Value{
		"finding":     render.Text(f.label),
		"severity":    render.Text(string(f.severity)),
		"tactic":      list(f.tactics),
		"indicator":   render.NotApplicable(),
		"tool":        render.NotApplicable(),
		"code":        render.NotApplicable(),
		"requests":    render.NotApplicable(),
		"refused":     render.NotApplicable(),
		"files":       list(f.files),
		"attribution": list(f.attributions),
		"first":       when(f.first),
		"last":        when(f.last),
		"attack":      list(f.attack),
		"atlas":       list(f.atlas),
		"evidence":    render.NotApplicable(),
		"what":        render.NotApplicable(),
		"targets":     render.NotApplicable(),
	}
	for _, column := range named.columns {
		cells[column] = list(f.named[column])
	}
	// An indicator names itself, in the column of its type.
	if column := named.byType[f.label]; column != "" && f.kind == kindIndicator {
		cells[column] = render.Text(f.indicator)
	}
	if len(f.targets) > 0 {
		cells["targets"] = render.Text(strings.Join(f.targets, "; "))
	}
	if len(f.evidence) > 0 {
		// The lines stand as the report writes them under what, every one of them.
		cells["what"] = render.Lines(f.lines())
		items := make([][]render.Field, len(f.evidence))
		for i, e := range f.evidence {
			line := render.NotApplicable()
			if e.line > 0 {
				line = render.Int(int64(e.line))
			}
			items[i] = []render.Field{
				{Key: "time", Value: when(e.at)},
				{Key: "file", Value: render.Text(e.file)},
				{Key: "line", Value: line},
				{Key: "text", Value: render.Text(e.text)},
			}
		}
		cells["evidence"] = render.List(items)
	}
	if f.indicator != "" {
		cells["indicator"] = render.Text(f.indicator)
	}
	if f.tool != "" {
		cells["tool"] = render.Text(f.tool)
	}
	if f.kind == kindInjected {
		cells["requests"] = render.Int(int64(f.requests))
		cells["refused"] = render.Int(int64(f.refused))
		if f.code != "" {
			cells["code"] = render.Text(f.code)
		}
	}
	return orderCells("finding", cells, columns)
}

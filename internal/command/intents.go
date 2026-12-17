package command

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/get-sybers/slopmop/internal/intent"
	"github.com/get-sybers/slopmop/internal/render"
	"github.com/get-sybers/slopmop/internal/tactic"
	"github.com/get-sybers/slopmop/internal/trace"
)

// intentRun is one intent: the files that are its own, the period in which
// they were made and the techniques they show.
type intentRun struct {
	ref intent.Ref
	// forms are the frameworks whose form its identifier has.
	forms []string
	// from and until are when the first and the last of its files were made.
	from, until time.Time
	// timed counts its files that have a time, and recorded those whose time
	// is the creation time their file system keeps.
	timed, recorded int
	files           []string
	tactics         []string
	activities      []string
	// techniques are those of the activities its files show.
	techniques
	// tools are what its files run, and hits their watchlist matches.
	tools, hits []string
	level       tactic.Severity
	// asked is how the requests of the logs use its files.
	asked
}

// asked is how the requests of web-server logs use some files: how many do,
// and from the time of the first until that of the last. The times are
// those of the requests.
type asked struct {
	requests           int
	askedFrom, askedTo time.Time
}

// ask takes in the requests that use one file.
func (a *asked) ask(q trace.Requests) {
	a.requests += q.Count
	if !q.First.IsZero() && (a.askedFrom.IsZero() || q.First.Before(a.askedFrom)) {
		a.askedFrom = q.First
	}
	if q.Last.After(a.askedTo) {
		a.askedTo = q.Last
	}
}

// asking is the line of a block that says how its files were asked for, and
// false where no request uses them.
func (a asked) asking() (render.Detail, bool) {
	if a.requests == 0 {
		return render.Detail{}, false
	}
	text := counted(a.requests, "request", "requests")
	if !a.askedFrom.IsZero() {
		first, last := render.Stamp(a.askedFrom, nil), render.Stamp(a.askedTo, nil)
		text += " from " + first
		if last != first {
			text += " to " + last
		}
	}
	return render.Detail{Label: "asked for", Text: text}, true
}

// above is how many folders of the path to the folder read count as part of
// the path of a file: enough to read a run folder itself, tasks/<task>/i<number>.
const above = 3

// intentPrefix is what stands before the path of a file where a path is
// read for an intent: the folders above the one read. The folder is the one
// read; none is given where a path is whole.
func intentPrefix(folder string) string {
	prefix := ""
	if whole, err := filepath.Abs(folder); folder != "" && err == nil {
		for range above {
			prefix = filepath.Base(whole) + "/" + prefix
			whole = filepath.Dir(whole)
		}
	}
	return filepath.ToSlash(prefix)
}

// collectIntents groups the steps by the intent their path names, earliest
// first.
func (p pipeline) collectIntents(folder string, steps []trace.Step) ([]intentRun, map[string]string) {
	prefix := intentPrefix(folder)
	var runs []*intentRun
	at := map[string]*intentRun{}
	of := map[string]string{}
	for _, s := range steps {
		ref, ok := p.intents.Of(prefix + s.File.Path)
		if !ok {
			continue
		}
		r := at[ref.ID]
		if r == nil {
			r = &intentRun{ref: ref, forms: p.intents.Classify(ref.ID)}
			at[ref.ID] = r
			runs = append(runs, r)
		}
		if r.ref.Task == "" {
			r.ref.Task = ref.Task
		}
		of[s.File.Path] = ref.ID
		r.files = append(r.files, s.File.Path)
		r.tactics = appendUnique(r.tactics, s.Tactics...)
		r.tools = appendUnique(r.tools, s.Tools...)
		for _, hit := range s.Activities {
			r.add(p, hit)
			r.activities = appendUnique(r.activities, hit.Name)
		}
		r.run(p, s.Tools)
		for _, h := range s.IntelHits {
			r.hits = appendUnique(r.hits, h.Attribution+": "+h.Value)
		}
		r.ask(s.Requests)
		// A web-server log gives a period no time: its requests are dated, not its file.
		made, recorded := s.File.Made()
		if made.IsZero() || s.Log != "" {
			continue
		}
		if r.timed == 0 || made.Before(r.from) {
			r.from = made
		}
		if r.timed == 0 || made.After(r.until) {
			r.until = made
		}
		r.timed++
		if recorded {
			r.recorded++
		}
	}
	out := make([]intentRun, len(runs))
	for i, r := range runs {
		if len(r.tactics) > 0 {
			r.level = p.highest(r.tactics)
		}
		out[i] = *r
	}
	sort.SliceStable(out, func(i, j int) bool { return before(out[i], out[j]) })
	return out, of
}

// before orders two intents by when they begin; one without a time comes
// last, and the number of the intent settles a tie.
func before(a, b intentRun) bool {
	switch {
	case (a.timed > 0) != (b.timed > 0):
		return a.timed > 0
	case !a.from.Equal(b.from):
		return a.from.Before(b.from)
	case len(a.ref.ID) != len(b.ref.ID):
		return len(a.ref.ID) < len(b.ref.ID)
	default:
		return a.ref.ID < b.ref.ID
	}
}

// span is the time from the first file of the intent to the last.
func (r intentRun) span() (time.Duration, bool) {
	if r.timed == 0 {
		return 0, false
	}
	return r.until.Sub(r.from).Round(time.Second), true
}

// What the period of an intent is read from.
const (
	byCreation = "creation"
	byTimeline = "name or modified"
	byBoth     = "both"
)

// timedBy says which time of its files gives the period of an intent.
func (r intentRun) timedBy() string {
	switch {
	case r.timed == 0:
		return ""
	case r.recorded == r.timed:
		return byCreation
	case r.recorded == 0:
		return byTimeline
	default:
		return byBoth
	}
}

// intentBlocks is the timeline by intent: a block for each, in the order the
// intents began, with when it ran, the tactics its files show and each
// technique under its tactic. Every intent has its block, however many there are.
func (w reportRun) intentBlocks() []render.Group {
	all := w.result.intents
	entries := make([]render.Entry, len(all))
	files, recorded := 0, 0
	for i, r := range all {
		period := "-"
		if r.timed > 0 {
			period = render.Stamp(r.from, nil)
			if last := render.Stamp(r.until, nil); last != period {
				period += " to " + last
			}
		}
		entries[i] = render.Entry{Level: string(r.level), Cells: []string{r.ref.ID, formOf(r.forms), period}}
		entries[i].Rows, entries[i].Detail = w.block(r.tactics, r.techniques, r.tools, r.hits)
		if line, is := r.asking(); is {
			entries[i].Detail = append(entries[i].Detail, line)
		}
		files, recorded = files+len(r.files), recorded+r.recorded
	}
	groups := []render.Group{{Blocks: true, Heads: heads(), Entries: entries}}
	if other := files - recorded; other > 0 {
		line := strconv.Itoa(other) + " of " + counted(files, "file is", "files are") +
			" timed by name or last change: their creation time is not recorded, or is that of a copy, which is after the last change"
		groups = append(groups, render.Group{Entries: []render.Entry{{Cells: []string{line}}}})
	}
	return groups
}

// formOf says which frameworks write an identifier in its form, which is no
// sign that one of them was used.
func formOf(forms []string) string {
	switch len(forms) {
	case 0:
		return "has the form of no framework"
	case 1:
		return "has the form of " + forms[0]
	default:
		return "has the form of " + strings.Join(forms[:len(forms)-1], ", ") + " and " + forms[len(forms)-1]
	}
}

// or is a text, or another where there is none.
func or(text, otherwise string) string {
	if text == "" {
		return otherwise
	}
	return text
}

// intentRow fills one row of the intent class.
func intentRow(r intentRun, columns []render.Column) ([]render.Value, error) {
	list := func(items []string) render.Value {
		if len(items) == 0 {
			return render.NotApplicable()
		}
		return render.Text(strings.Join(items, ", "))
	}
	cells := map[string]render.Value{
		"intent":     render.Text(r.ref.ID),
		"form":       list(r.forms),
		"task":       render.NotApplicable(),
		"from":       when(r.from),
		"until":      when(r.until),
		"seconds":    render.NotApplicable(),
		"timed_by":   render.NotApplicable(),
		"files":      list(r.files),
		"tactics":    list(r.tactics),
		"activities": list(r.activities),
		"attack":     list(r.attack),
		"atlas":      list(r.atlas),
		"severity":   render.NotApplicable(),
		"asked":      render.NotApplicable(),
		"asked_from": when(r.askedFrom),
		"asked_to":   when(r.askedTo),
	}
	if r.requests > 0 {
		cells["asked"] = render.Int(int64(r.requests))
	}
	if r.ref.Task != "" {
		cells["task"] = render.Text(r.ref.Task)
	}
	if d, ok := r.span(); ok {
		cells["seconds"] = render.Int(int64(d / time.Second))
		cells["timed_by"] = render.Text(r.timedBy())
	}
	if r.level != "" {
		cells["severity"] = render.Text(string(r.level))
	}
	return orderCells("intent", cells, columns)
}

func (w reportRun) intentTable(columns []render.Column, add func([]render.Value) error) error {
	for _, r := range w.result.intents {
		row, err := intentRow(r, columns)
		if err != nil {
			return err
		}
		if err := add(row); err != nil {
			return err
		}
	}
	return nil
}

// intentCount is the count the summary gives, with no line when there is none.
func intentCount(a analysis) []metric {
	if len(a.intents) == 0 {
		return nil
	}
	return []metric{{name: "intents", value: len(a.intents)}}
}

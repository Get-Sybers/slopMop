package command

import (
	"slices"
	"sort"
	"strings"

	"github.com/get-sybers/slopmop/internal/trace"
)

// listInjected lists the code the requests of the logs inject and the files
// hold, each code once, in the order of the timeline: what it starts and
// shows, who sent it, and the logs and the files that hold it.
func (p pipeline) listInjected(steps []trace.Step) []*finding {
	byCode := map[string]*finding{}
	var order []*finding
	// started keeps what each code starts until it is known whether the server read the code.
	type started struct{ commands, tools []string }
	starts := map[*finding]started{}
	of := func(form, code string, commands, fed, takes, tools []string) *finding {
		key := trace.CodeKey(form, code)
		f, known := byCode[key]
		if !known {
			f = &finding{kind: kindInjected, label: form, code: code, named: map[string][]string{}}
			starts[f] = started{commands, tools}
			p.name(f, labelCommand, slices.Concat(commands, takes, fed)...)
			f.runs, f.fed, f.reads = commands, fed, takes
			byCode[key] = f
			order = append(order, f)
		}
		return f
	}
	for _, s := range steps {
		for _, in := range s.Injections {
			f := of(in.Form, in.Code, in.Commands, in.Fed, in.Takes, in.Tools)
			f.files = f.inFiles.union(f.files, append([]string{s.File.Path}, in.Held...))
			f.pages = appendUnique(f.pages, in.Pages...)
			f.wrote = appendUnique(f.wrote, in.Wrote...)
			f.requests += in.Requests.Count
			f.refused += in.Refused
			f.reasons = appendUnique(f.reasons, in.Reasons...)
			f.seen(in.Requests.First)
			f.seen(in.Requests.Last)
			p.name(f, labelClient, in.Clients...)
			p.name(f, labelFile, in.Pages...)
			p.name(f, labelFile, in.Wrote...)
			for _, r := range in.Requests.Kept {
				if len(f.evidence) < maxCited {
					f.evidence = append(f.evidence, dated{cited{cite: cite{r.Log, r.Line}, text: r.Text, command: r.Text}, r.At})
				}
			}
		}
	}
	// A file that holds the code shows it at the time of the file, and alone
	// where no request of a log carries the code.
	for _, s := range steps {
		for _, h := range s.Holds {
			f := of(h.Form, h.Code, h.Commands, h.Fed, h.Takes, h.Tools)
			f.files = f.inFiles.union(f.files, []string{s.File.Path})
			f.held = f.inHeld.union(f.held, []string{s.File.Path})
			f.seen(s.FileTime())
			if h.Page != "" {
				f.pages = appendUnique(f.pages, h.Page)
			}
			p.name(f, labelFile, h.Page)
			if f.requests == 0 && len(f.evidence) < maxCited {
				text := shortLine(h.Code)
				f.evidence = append(f.evidence, dated{cited{cite: cite{s.File.Path, 0}, text: text, command: text}, s.FileTime()})
			}
		}
	}
	asked := map[string]trace.Requests{}
	for _, s := range steps {
		asked[s.File.Path] = s.Requests
	}
	for _, f := range order {
		// Code that HTTP.sys refused each time, and that no file holds, started nothing.
		if f.reached() {
			p.shownBy(f, f.code, starts[f].commands, starts[f].tools)
		}
		sort.SliceStable(f.evidence, func(i, j int) bool {
			x, y := f.evidence[i].at, f.evidence[j].at
			return !x.IsZero() && (y.IsZero() || x.Before(y))
		})
		sort.Strings(f.held)
		for _, path := range f.wrote {
			for _, r := range asked[path].Kept {
				carries := slices.ContainsFunc(f.evidence, func(e dated) bool { return e.file == r.Log && e.line == r.Line })
				if !carries && len(f.readBack) < maxCited {
					f.readBack = append(f.readBack, dated{cited{cite: cite{r.Log, r.Line}, text: r.Text, command: r.Text}, r.At})
				}
			}
		}
	}
	return order
}

// shownBy gives injected code the tactics and the techniques of what it
// starts and of the activities its text shows.
func (p pipeline) shownBy(f *finding, code string, commands, tools []string) {
	for _, hit := range p.activities.Read(code + "\n" + strings.Join(commands, "\n")) {
		f.tactics = appendUnique(f.tactics, hit.Tactics...)
		f.attack = appendUnique(f.attack, hit.Attack...)
		f.atlas = appendUnique(f.atlas, p.atlasOf(hit)...)
	}
	for _, tool := range tools {
		for _, at := range p.tactics.Classify(tool) {
			f.tactics = appendUnique(f.tactics, at.Tactic)
			if at.Technique != "" {
				f.attack = appendUnique(f.attack, at.Technique)
				f.atlas = appendUnique(f.atlas, p.catalogue.AtlasFor([]string{at.Technique})...)
			}
		}
	}
}

// name lists values in the column of a label and, but for who sent the
// code, among the targets of the finding.
func (p pipeline) name(f *finding, label string, values ...string) {
	column := p.entities.byLabel[label]
	for _, value := range values {
		if value == "" {
			continue
		}
		if column != "" {
			f.named[column] = appendUnique(f.named[column], value)
		}
		if label != labelClient {
			f.targets = appendUnique(f.targets, label+" "+value)
		}
	}
}

// shortLine cuts a text to the length of a line of evidence.
func shortLine(text string) string {
	const most = 200
	if len(text) <= most {
		return text
	}
	cut := most - len(ellipsis)
	for cut > 0 && text[cut]&0xc0 == 0x80 {
		cut--
	}
	return text[:cut] + ellipsis
}

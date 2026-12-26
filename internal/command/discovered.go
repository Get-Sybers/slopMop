package command

import (
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/get-sybers/slopmop/internal/activity"
	"github.com/get-sybers/slopmop/internal/evidence"
	"github.com/get-sybers/slopmop/internal/exposure"
	"github.com/get-sybers/slopmop/internal/trace"
)

// maxShown is how many lines one output keeps as evidence of what the
// accounts and the identifiers it holds show.
const maxShown = 12

// sighting is one line of an output that shows something by the shape of
// what it holds: an account the scripts collected, or an identifier.
type sighting struct {
	file string
	// line is 0 for an output that has no lines; the subject then stands for itself.
	line    int
	subject string
	shown   exposure.Shown
	// plain marks a shape that says the least of its subject.
	plain bool
}

// lineCache gives the lines of a file, and holds those of the file asked
// for last: the lines are asked for a file at a time.
type lineCache struct {
	text  func(path string) string
	file  string
	held  bool
	lines []string
}

func (l *lineCache) of(file string) []string {
	if !l.held || l.file != file {
		l.file, l.held, l.lines = file, true, strings.Split(l.text(file), "\n")
	}
	return l.lines
}

// discover gives each output what it shows by the shape of what it holds
// first, an account the scripts collected or a security identifier. text
// opens a file again, and may says which files can hold an identifier at all.
func (p pipeline) discover(steps []trace.Step, text func(path string) string, may map[string]bool, all []exposed) {
	lines := &lineCache{text: text}
	seen := p.accounts(all, lines)
	seen = append(seen, p.identifiers(steps, may, lines)...)
	if len(seen) == 0 {
		return
	}
	// A shape that says the least counts where nothing says more: of the
	// same account or identifier in that output, or of the same line.
	type place struct {
		file, subject string
		line          int
	}
	said := map[place]bool{}
	for _, s := range seen {
		if !s.plain {
			said[place{file: s.file, subject: s.subject}] = true
			said[place{file: s.file, line: s.line}] = s.line > 0
		}
	}
	type key struct{ file, activity string }
	type sight struct {
		technique string
		lines     []int
		values    []string
		// held are the lines and the values listed so far.
		held map[sighting]bool
	}
	sights := map[key]*sight{}
	for _, s := range seen {
		if s.plain && (said[place{file: s.file, subject: s.subject}] || said[place{file: s.file, line: s.line}]) {
			continue
		}
		at := sights[key{s.file, s.shown.Activity}]
		if at == nil {
			at = &sight{technique: s.shown.Technique, held: map[sighting]bool{}}
			sights[key{s.file, s.shown.Activity}] = at
		}
		one := sighting{line: s.line}
		if s.line == 0 {
			one.subject = s.subject
		}
		switch {
		case at.held[one]:
		case s.line == 0:
			at.values = append(at.values, s.subject)
		default:
			at.lines = append(at.lines, s.line)
		}
		at.held[one] = true
	}
	for i := range steps {
		file := steps[i].File.Path
		for _, shown := range p.exposures.Shows() {
			s := sights[key{file, shown.Activity}]
			if s == nil {
				continue
			}
			hit := activity.Hit{
				Name: shown.Activity, Attack: []string{s.technique},
				Tactics: tacticsOf(s.technique, p.tactics, p.catalogue), Lines: len(s.lines) + len(s.values),
			}
			slices.Sort(s.lines)
			for _, n := range s.lines {
				if len(hit.Evidence) < maxShown {
					hit.Evidence = append(hit.Evidence, activity.Evidence{Line: n, Text: quoted(lines.of(file)[n-1])})
				}
			}
			for _, value := range s.values {
				if len(hit.Evidence) < maxShown {
					hit.Evidence = append(hit.Evidence, activity.Evidence{Text: quoted(value)})
				}
			}
			steps[i].Activities = append(steps[i].Activities, hit)
			steps[i].Tactics = appendUnique(steps[i].Tactics, hit.Tactics...)
		}
	}
}

// accounts lists what the accounts the scripts collected show: each line of
// the output that holds an account first, and names it, shows what its shape
// says there. The accounts of one output are read together, so it is opened once.
func (p pipeline) accounts(all []exposed, lines *lineCache) []sighting {
	byFile := map[string][]int{}
	var files []string
	var plain []int
	for i, e := range all {
		if !e.kind.Account || e.seen != seenCollected || e.begun.file == "" {
			continue
		}
		file := e.begun.file
		// An account no line of its output names needs no line of it.
		if !slices.ContainsFunc(e.named, func(c cite) bool { return c.file == file && c.line >= 1 }) {
			plain = append(plain, i)
			continue
		}
		if _, listed := byFile[file]; !listed {
			files = append(files, file)
		}
		byFile[file] = append(byFile[file], i)
	}
	sort.Strings(files)
	found := map[int][]sighting{}
	of := func(i, number int, line exposure.Line) {
		e := all[i]
		if shown, plain, ok := p.exposures.Collected(e.kind.Name, e.value, e.services, line); ok {
			found[i] = append(found[i], sighting{file: e.begun.file, line: number, subject: e.value, shown: shown, plain: plain})
		}
	}
	for _, file := range files {
		in := lines.of(file)
		// One line can name thousands of accounts, so it is read once for all of them.
		on := map[int][]int{}
		for _, i := range byFile[file] {
			for _, c := range all[i].named {
				if c.file == file && c.line >= 1 && c.line <= len(in) {
					on[c.line] = append(on[c.line], i)
				}
			}
		}
		for _, number := range slices.Sorted(maps.Keys(on)) {
			line := exposure.NewLine(in[number-1])
			for _, i := range on[number] {
				of(i, number, line)
			}
		}
		plain = append(plain, byFile[file]...)
	}
	// An account of an output that has no lines stands for itself.
	for _, i := range plain {
		if len(found[i]) == 0 {
			of(i, 0, exposure.NewLine(""))
		}
	}
	// The sightings stand in the order of the accounts.
	var seen []sighting
	for i := range all {
		seen = append(seen, found[i]...)
	}
	return seen
}

// identifiers lists what the identifiers of the outputs show. The files are
// read in the order of the timeline, one at a time: an identifier is found
// by the output that holds it first, and one a script holds first was brought.
func (p pipeline) identifiers(steps []trace.Step, may map[string]bool, lines *lineCache) []sighting {
	var seen []sighting
	known := map[string]bool{}
	for _, s := range steps {
		file := s.File.Path
		if s.Log != "" || !may[file] {
			continue
		}
		here := map[string]bool{}
		for n, line := range lines.of(file) {
			for _, found := range p.exposures.Identified(line) {
				subject := strings.ToLower(found.Value)
				if known[subject] && !here[subject] {
					continue
				}
				here[subject] = true
				if s.File.Role != evidence.Script {
					seen = append(seen, sighting{file: file, line: n + 1, subject: found.Value, shown: found.Shown, plain: found.Plain})
				}
			}
		}
		for subject := range here {
			known[subject] = true
		}
	}
	return seen
}

// quoted is a line as evidence quotes it: on one line, its space folded,
// and cut where it runs long. It is no part of the text it was read from,
// which is let go of.
func quoted(line string) string {
	return strings.Clone(shorten(strings.Join(strings.Fields(line), " ")))
}

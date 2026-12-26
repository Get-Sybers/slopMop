// Package intent names the intent a file of evidence belongs to, by an ARTEX
// run folder or session name or by the identifier a file or folder carries,
// and the frameworks whose form that identifier has.
package intent

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
)

//go:embed paths.json
var raw []byte

const (
	groupID   = "id"
	groupTask = "task"
)

type ruleSpec struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
}

type rule struct {
	rx       *regexp.Regexp
	id, task int
}

type form struct {
	name string
	rx   *regexp.Regexp
}

// Table holds the rules that find an intent in a path, in the order they are
// tried, and the forms of the identifiers of each framework.
type Table struct {
	rules  []rule
	reject []string
	forms  []form
}

// Ref names an intent, and its task where the path gives one.
type Ref struct {
	ID   string
	Task string
}

// Load decodes and validates the embedded rules.
func Load() (Table, error) {
	return decode(raw)
}

func decode(data []byte) (Table, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc struct {
		Rules  []ruleSpec `json:"rules"`
		Reject []string   `json:"reject"`
		Forms  []ruleSpec `json:"forms"`
	}
	if err := dec.Decode(&doc); err != nil {
		return Table{}, fmt.Errorf("paths.json: %w", err)
	}
	if dec.More() {
		return Table{}, errors.New("paths.json: trailing data")
	}
	if len(doc.Rules) == 0 {
		return Table{}, errors.New("paths.json: no rules")
	}
	table := Table{reject: doc.Reject}
	names := map[string]bool{}
	for _, spec := range doc.Rules {
		if spec.Name == "" || names[spec.Name] {
			return Table{}, fmt.Errorf("paths.json: the rule name %q is empty or used twice", spec.Name)
		}
		names[spec.Name] = true
		rx, err := regexp.Compile(spec.Pattern)
		if err != nil {
			return Table{}, fmt.Errorf("paths.json: %s: %w", spec.Name, err)
		}
		r := rule{rx: rx, id: rx.SubexpIndex(groupID), task: rx.SubexpIndex(groupTask)}
		if r.id < 0 {
			return Table{}, fmt.Errorf("paths.json: %s has no group named %s", spec.Name, groupID)
		}
		for _, group := range rx.SubexpNames() {
			if group != "" && group != groupID && group != groupTask {
				return Table{}, fmt.Errorf("paths.json: %s names the group %q, which is neither %s nor %s", spec.Name, group, groupID, groupTask)
			}
		}
		table.rules = append(table.rules, r)
	}
	for i, id := range doc.Reject {
		if id == "" || slices.Contains(doc.Reject[:i], id) {
			return Table{}, fmt.Errorf("paths.json: the rejected name %q is empty or listed twice", id)
		}
	}
	forms, err := decodeForms(doc.Forms)
	if err != nil {
		return Table{}, err
	}
	table.forms = forms
	return table, nil
}

func decodeForms(specs []ruleSpec) ([]form, error) {
	if len(specs) == 0 {
		return nil, errors.New("paths.json: no forms")
	}
	var forms []form
	for i, spec := range specs {
		if spec.Name == "" || slices.ContainsFunc(specs[:i], func(s ruleSpec) bool { return s.Name == spec.Name }) {
			return nil, fmt.Errorf("paths.json: the form name %q is empty or used twice", spec.Name)
		}
		rx, err := regexp.Compile(spec.Pattern)
		if err != nil {
			return nil, fmt.Errorf("paths.json: the form of %s: %w", spec.Name, err)
		}
		if !anchored(spec.Pattern) {
			return nil, fmt.Errorf("paths.json: the form of %s is not anchored at both ends: write ^(?:...)$", spec.Name)
		}
		if rx.NumSubexp() > 0 {
			return nil, fmt.Errorf("paths.json: the form of %s has a group", spec.Name)
		}
		forms = append(forms, form{name: spec.Name, rx: rx})
	}
	return forms, nil
}

// anchored reports whether every match of a pattern begins at the start of
// the text and ends at its end.
func anchored(pattern string) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false
	}
	re = re.Simplify()
	return re.Op == syntax.OpConcat && len(re.Sub) >= 2 &&
		re.Sub[0].Op == syntax.OpBeginText && re.Sub[len(re.Sub)-1].Op == syntax.OpEndText
}

// Classify names the frameworks whose form an identifier has, in the order of
// the table. A form says how a framework writes an identifier and attributes
// nothing; a rejected name has none.
func (t Table) Classify(id string) []string {
	if slices.Contains(t.reject, id) {
		return nil
	}
	var names []string
	for _, f := range t.forms {
		if f.rx.MatchString(id) {
			names = append(names, f.name)
		}
	}
	return names
}

// Of returns the intent a slash-separated path names. The first rule that
// matches decides, by its last match: the folder nearest the file. The task
// is the one any rule finds beside that intent.
func (t Table) Of(path string) (Ref, bool) {
	for _, r := range t.rules {
		found := r.named(path)
		for i := len(found) - 1; i >= 0; i-- {
			if id := found[i].ID; !slices.Contains(t.reject, id) {
				return Ref{ID: id, Task: t.taskOf(path, id)}, true
			}
		}
	}
	return Ref{}, false
}

func (t Table) taskOf(path, id string) string {
	for _, r := range t.rules {
		if r.task < 0 {
			continue
		}
		found := r.named(path)
		for i := len(found) - 1; i >= 0; i-- {
			if found[i].ID == id {
				return found[i].Task
			}
		}
	}
	return ""
}

// named lists the intents a rule finds in a path, in its order. What ends one
// name may begin the next, as the slash between two folders does, so the search
// goes on from the last digit of a name and not from behind what ends it.
func (r rule) named(path string) []Ref {
	var found []Ref
	for {
		m := r.rx.FindStringSubmatchIndex(path)
		if m == nil {
			return found
		}
		from, to := m[2*r.id], m[2*r.id+1]
		ref := Ref{ID: path[from:to]}
		if r.task >= 0 && m[2*r.task] >= 0 {
			ref.Task = path[m[2*r.task]:m[2*r.task+1]]
		}
		found = append(found, ref)
		// A match that ends the path leaves nothing, and one of no length would never end the search.
		if m[1] == len(path) || to-1 <= 0 {
			return found
		}
		path = path[to-1:]
	}
}

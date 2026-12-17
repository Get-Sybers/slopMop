// Package injection reads the code a request path injects into a page the
// server compiles, as the exploit of CVE-2026-142748 (NemesIIS) writes it,
// and the commands that code starts, using injections.json; no I/O.
package injection

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

//go:embed injections.json
var raw []byte

// The groups of the patterns of the data file.
const (
	groupCode      = "code"
	groupPage      = "page"
	groupProgram   = "program"
	groupArguments = "arguments"
	groupFrom      = "from"
	groupName      = "name"
)

// The bounds on what one text gives: evidence is hostile.
const (
	// MaxText is how many bytes of a text are read for code.
	MaxText = 64 << 10
	// maxCode is how many bytes of the code are kept.
	maxCode = 4 << 10
	// maxCommand is how many bytes of one command are kept, and maxCommands how many commands.
	maxCommand  = 2 << 10
	maxCommands = 32
	// maxTakes is how many fields of the request are named.
	maxTakes = 16
)

// Code is what a text injects.
type Code struct {
	// Form names how the code is injected, such as NemesIIS.
	Form string
	// Text is the injected code made readable, one statement after another;
	// it is empty where the text breaks out and its code is not read.
	Text string
	// Commands are the command lines the code starts, as it writes them.
	Commands []string
	// Takes are the fields of the request the code reads, as it writes
	// them: what it does with one is not in the text.
	Takes []string
	// Page is the page the text has the server compile, slash separated.
	Page string
}

// Table holds how injected code is written and read.
type Table struct {
	breaks   rewrite
	readable []rewrite
	// needles are the forms of a line break, in each case: a text that
	// holds none injects nothing.
	needles []string
	forms   []form
	starts  []*regexp.Regexp
	takes   *regexp.Regexp
}

// rewrite reads each of the ways a character is written as the character.
type rewrite struct {
	to string
	rx *regexp.Regexp
}

type form struct {
	name              string
	opens, code, page *regexp.Regexp
	marks             []string
}

type rewriteSpec struct {
	To   string   `json:"to"`
	From []string `json:"from"`
}

type formSpec struct {
	Name  string   `json:"name"`
	Opens string   `json:"opens"`
	Code  string   `json:"code"`
	Page  string   `json:"page"`
	Marks []string `json:"marks"`
}

// Load decodes and validates the embedded table.
func Load() (Table, error) {
	return decode(raw)
}

func decode(data []byte) (Table, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc struct {
		Breaks   rewriteSpec   `json:"breaks"`
		Readable []rewriteSpec `json:"readable"`
		Forms    []formSpec    `json:"forms"`
		Starts   []string      `json:"starts"`
		Takes    string        `json:"takes"`
	}
	if err := dec.Decode(&doc); err != nil {
		return Table{}, fmt.Errorf("injections.json: %w", err)
	}
	if dec.More() {
		return Table{}, errors.New("injections.json: trailing data")
	}
	var t Table
	var err error
	if t.breaks, err = compileRewrite(doc.Breaks); err != nil {
		return Table{}, fmt.Errorf("injections.json breaks: %w", err)
	}
	if t.readable, err = compileRewrites(doc.Readable); err != nil {
		return Table{}, err
	}
	if t.forms, err = compileForms(doc.Forms); err != nil {
		return Table{}, err
	}
	if t.starts, err = compileStarts(doc.Starts); err != nil {
		return Table{}, err
	}
	for _, from := range doc.Breaks.From {
		for _, needle := range []string{from, strings.ToLower(from), strings.ToUpper(from)} {
			if !slices.Contains(t.needles, needle) {
				t.needles = append(t.needles, needle)
			}
		}
	}
	if t.takes, err = regexp.Compile(doc.Takes); err != nil {
		return Table{}, fmt.Errorf("injections.json takes: %w", err)
	}
	if !grouped(t.takes, []string{groupFrom, groupName}, nil) {
		return Table{}, fmt.Errorf("injections.json takes: needs the groups %s and %s, and no other", groupFrom, groupName)
	}
	return t, nil
}

func compileRewrites(specs []rewriteSpec) ([]rewrite, error) {
	var all []rewrite
	for i, spec := range specs {
		rw, err := compileRewrite(spec)
		if err != nil {
			return nil, fmt.Errorf("injections.json readable[%d]: %w", i, err)
		}
		all = append(all, rw)
	}
	return all, nil
}

func compileForms(specs []formSpec) ([]form, error) {
	if len(specs) == 0 {
		return nil, errors.New("injections.json: no forms")
	}
	var all []form
	names := map[string]bool{}
	for _, spec := range specs {
		if spec.Name == "" || names[spec.Name] {
			return nil, fmt.Errorf("injections.json: the name %q is empty or used twice", spec.Name)
		}
		names[spec.Name] = true
		f, err := compileForm(spec)
		if err != nil {
			return nil, fmt.Errorf("injections.json: %s: %w", spec.Name, err)
		}
		all = append(all, f)
	}
	return all, nil
}

// compileStarts compiles how code starts a program: each expression names
// the program, its arguments or both.
func compileStarts(exprs []string) ([]*regexp.Regexp, error) {
	if len(exprs) == 0 {
		return nil, errors.New("injections.json: no starts")
	}
	var all []*regexp.Regexp
	for i, expr := range exprs {
		rx, err := regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("injections.json starts[%d]: %w", i, err)
		}
		if !grouped(rx, []string{groupProgram}, []string{groupArguments}) && !grouped(rx, []string{groupArguments}, nil) {
			return nil, fmt.Errorf("injections.json starts[%d]: needs the group %s, the group %s or both, and no other",
				i, groupProgram, groupArguments)
		}
		all = append(all, rx)
	}
	return all, nil
}

// compileRewrite makes one expression of the ways a character is written,
// the longest first and whatever the case of their letters.
func compileRewrite(spec rewriteSpec) (rewrite, error) {
	if spec.To == "" || len(spec.From) == 0 {
		return rewrite{}, errors.New("needs what is written and what it is read as")
	}
	from := slices.Clone(spec.From)
	sort.SliceStable(from, func(i, j int) bool { return len(from[i]) > len(from[j]) })
	quoted := make([]string, len(from))
	for i, f := range from {
		if f == "" || slices.Contains(from[:i], f) {
			return rewrite{}, fmt.Errorf("%q is empty or given twice", f)
		}
		quoted[i] = regexp.QuoteMeta(f)
	}
	rx, err := regexp.Compile("(?i)" + strings.Join(quoted, "|"))
	if err != nil {
		return rewrite{}, err
	}
	return rewrite{to: spec.To, rx: rx}, nil
}

func compileForm(spec formSpec) (form, error) {
	f := form{name: spec.Name, marks: spec.Marks}
	var err error
	if f.opens, err = regexp.Compile(spec.Opens); err != nil {
		return form{}, fmt.Errorf("opens: %w", err)
	}
	if f.code, err = regexp.Compile(spec.Code); err != nil {
		return form{}, fmt.Errorf("code: %w", err)
	}
	if f.page, err = regexp.Compile(spec.Page); err != nil {
		return form{}, fmt.Errorf("page: %w", err)
	}
	switch {
	case spec.Opens == "" || f.opens.NumSubexp() != 0:
		return form{}, errors.New("opens needs an expression with no group")
	case !grouped(f.code, []string{groupCode}, nil):
		return form{}, fmt.Errorf("code needs the group %s and no other", groupCode)
	case !grouped(f.page, []string{groupPage}, nil):
		return form{}, fmt.Errorf("page needs the group %s and no other", groupPage)
	}
	if len(spec.Marks) == 0 {
		return form{}, errors.New("no marks")
	}
	for i, mark := range spec.Marks {
		if utf8.RuneCountInString(mark) < 2 || slices.Contains(spec.Marks[:i], mark) {
			return form{}, fmt.Errorf("the mark %q has fewer than two characters or is given twice", mark)
		}
	}
	return f, nil
}

// grouped reports whether an expression has every group of needed, any of
// optional and no other.
func grouped(rx *regexp.Regexp, needed, optional []string) bool {
	if rx == nil {
		return false
	}
	names := rx.SubexpNames()[1:]
	for _, name := range needed {
		if !slices.Contains(names, name) {
			return false
		}
	}
	for i, name := range names {
		if !slices.Contains(needed, name) && !slices.Contains(optional, name) || slices.Contains(names[:i], name) {
			return false
		}
	}
	return true
}

// Marks returns what a binary that holds injected code holds as UTF-16: each
// mark of each form, once.
func (t Table) Marks() []string {
	var marks []string
	for _, f := range t.forms {
		for _, mark := range f.marks {
			if !slices.Contains(marks, mark) {
				marks = append(marks, mark)
			}
		}
	}
	return marks
}

// Carries reports whether a text holds a line break in one of the ways the
// table gives: a text that holds none injects nothing. It is cheap.
func (t Table) Carries(text string) bool {
	for _, needle := range t.needles {
		if strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

// Readable writes a text as the code it carries reads: a line break as "; ",
// a quotation mark however it is written as the mark, an encoded space as a
// space. plus says the text writes a space as "+", as a path of a W3C log does.
func (t Table) Readable(text string, plus bool) string {
	if plus {
		text = strings.ReplaceAll(text, "+", " ")
	}
	text = t.breaks.rx.ReplaceAllLiteralString(text, t.breaks.to)
	for _, rw := range t.readable {
		text = rw.rx.ReplaceAllLiteralString(text, rw.to)
	}
	return text
}

// Read returns the code a text injects, and false for a text that injects
// none: one with no line break, or with neither the opening of a form nor
// code of it. Only the first MaxText bytes are read.
func (t Table) Read(text string, plus bool) (Code, bool) {
	if len(text) > MaxText {
		text = cut(text, MaxText, "")
	}
	if !t.Carries(text) {
		return Code{}, false
	}
	readable := t.Readable(text, plus)
	for _, f := range t.forms {
		body := f.code.FindStringSubmatch(readable)
		if body == nil && !f.opens.MatchString(readable) {
			continue
		}
		c := Code{Form: f.name}
		if page := f.page.FindStringSubmatch(readable); page != nil {
			c.Page = strings.ReplaceAll(page[f.page.SubexpIndex(groupPage)], `\`, "/")
		}
		if body != nil {
			whole := tidy(body[f.code.SubexpIndex(groupCode)])
			c.Commands = t.commands(whole)
			c.Takes = t.taken(whole)
			c.Text = cut(whole, maxCode, ellipsis)
		}
		return c, true
	}
	return Code{}, false
}

const ellipsis = "..."

// tidy writes the statements of code one after another, with one break
// between two and none at either end.
func tidy(code string) string {
	code = strings.Join(strings.Fields(code), " ")
	for strings.Contains(code, "; ; ") {
		code = strings.ReplaceAll(code, "; ; ", "; ")
	}
	return strings.Trim(code, "; ")
}

// commands returns the command lines code starts, in its order: each
// program with its arguments. Arguments set apart from their program, as a
// property on another line is, join the program that has none.
func (t Table) commands(code string) []string {
	type part struct {
		at                 int
		program, arguments string
		named              bool
	}
	var parts []part
	for _, rx := range t.starts {
		program, arguments := rx.SubexpIndex(groupProgram), rx.SubexpIndex(groupArguments)
		for _, m := range rx.FindAllStringSubmatchIndex(code, maxCommands) {
			p := part{at: m[0]}
			if program > 0 && m[2*program] >= 0 {
				p.program, p.named = literal(code[m[2*program]:m[2*program+1]]), true
			}
			if arguments > 0 && m[2*arguments] >= 0 {
				p.arguments = literal(code[m[2*arguments]:m[2*arguments+1]])
			}
			parts = append(parts, p)
		}
	}
	sort.SliceStable(parts, func(i, j int) bool { return parts[i].at < parts[j].at })
	var lines []string
	open, pending := -1, ""
	for _, p := range parts {
		switch {
		case p.named:
			line := p.program
			if p.arguments == "" && pending != "" {
				p.arguments, pending = pending, ""
			}
			open = -1
			if p.arguments != "" {
				line += " " + p.arguments
			} else {
				open = len(lines)
			}
			lines = append(lines, line)
		case open >= 0:
			lines[open] += " " + p.arguments
			open = -1
		default:
			pending = p.arguments
		}
	}
	var kept []string
	for _, line := range lines {
		line = cut(strings.TrimSpace(line), maxCommand, ellipsis)
		if line != "" && len(kept) < maxCommands {
			kept = append(kept, line)
		}
	}
	return kept
}

// literal reads a string literal of Visual Basic, which writes a quotation
// mark inside one as two.
func literal(s string) string {
	return strings.ReplaceAll(s, `""`, `"`)
}

// taken returns the fields of the request code reads, each once, as the
// code writes them.
func (t Table) taken(code string) []string {
	var fields []string
	for _, m := range t.takes.FindAllStringSubmatch(code, -1) {
		field := "Request." + m[t.takes.SubexpIndex(groupFrom)] + `("` + m[t.takes.SubexpIndex(groupName)] + `")`
		if slices.Contains(fields, field) {
			continue
		}
		if fields = append(fields, field); len(fields) == maxTakes {
			break
		}
	}
	return fields
}

// cut shortens s to limit bytes, ending in end and never inside a rune.
func cut(s string, limit int, end string) string {
	if len(s) <= limit {
		return s
	}
	at := limit - len(end)
	for at > 0 && !utf8.RuneStart(s[at]) {
		at--
	}
	return s[:at] + end
}

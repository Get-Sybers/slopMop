// Package injection reads the code a request path injects into a page the
// server compiles, as the exploit of CVE-2026-142748 (NemesIIS) writes it,
// and the commands that code starts, using injections.json; no I/O.
package injection

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

//go:embed injections.json
var raw []byte

// The groups of the patterns of the data file.
const (
	groupPage  = "page"
	groupName  = "name"
	groupAdds  = "adds"
	groupValue = "value"
	groupCode  = "code"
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
	// maxDepth is how far a value is followed through names and brackets,
	// maxParts how many parts it keeps, and maxRead how many bytes of expressions
	// one code has read: a name can stand for a long one again and again.
	maxDepth = 8
	maxParts = 64
	maxRead  = 1 << 20
	// maxWritten is how many bytes are kept of an expression given as the code writes it.
	maxWritten = 96
)

// Code is what a text injects.
type Code struct {
	// Form names how the code is injected, such as NemesIIS.
	Form string
	// Text is the statements of the code made readable, one after another,
	// without the lines that hold it in place, each slash as the backslash
	// the server compiles; it is empty where the text holds no statement.
	Text string
	// Commands are the command lines the code starts, as far as the code
	// writes them. A part it takes from the request stands as {header:name},
	// and a part it works out as {?}.
	Commands []string
	// Fed says, for each program the code starts with a command line it
	// does not write, where the line comes from: a field of the request, or
	// the expression as the code writes it.
	Fed []string
	// Takes are the fields of the request the code reads, such as "header
	// X-Cmd": what a request sent in one is not in the text.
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
	needles   []string
	forms     []form
	scaffold  []*regexp.Regexp
	assigns   *regexp.Regexp
	character *regexp.Regexp
	starts    []start
	takes     []take
}

// rewrite reads each of the ways a character is written as the character.
type rewrite struct {
	to string
	rx *regexp.Regexp
}

type form struct {
	name                string
	opens, closes, page *regexp.Regexp
	marks               []string
}

// start is one way code starts a program: a call, whose arguments are
// numbered from one, or a property that is set. with, where given, has to
// stand somewhere in the code.
type start struct {
	call, set, with    *regexp.Regexp
	program, arguments int
}

// take is one way code reads a field of the request.
type take struct {
	from string
	rx   *regexp.Regexp
}

type rewriteSpec struct {
	To   string   `json:"to"`
	From []string `json:"from"`
}

type formSpec struct {
	Name   string   `json:"name"`
	Opens  string   `json:"opens"`
	Closes string   `json:"closes"`
	Page   string   `json:"page"`
	Marks  []string `json:"marks"`
}

type startSpec struct {
	Call      string `json:"call"`
	Set       string `json:"set"`
	With      string `json:"with"`
	Program   int    `json:"program"`
	Arguments int    `json:"arguments"`
}

type takeSpec struct {
	From    string `json:"from"`
	Pattern string `json:"pattern"`
}

// Load decodes and validates the embedded table.
func Load() (Table, error) {
	return decode(raw)
}

func decode(data []byte) (Table, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc struct {
		Breaks    rewriteSpec   `json:"breaks"`
		Readable  []rewriteSpec `json:"readable"`
		Forms     []formSpec    `json:"forms"`
		Scaffold  []string      `json:"scaffold"`
		Assigns   string        `json:"assigns"`
		Character string        `json:"character"`
		Starts    []startSpec   `json:"starts"`
		Takes     []takeSpec    `json:"takes"`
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
	if t.scaffold, err = compileAll("scaffold", doc.Scaffold); err != nil {
		return Table{}, err
	}
	if t.assigns, err = compileGrouped("assigns", doc.Assigns, []string{groupName, groupValue}, []string{groupAdds}); err != nil {
		return Table{}, err
	}
	if t.character, err = compileGrouped("character", doc.Character, []string{groupCode}, nil); err != nil {
		return Table{}, err
	}
	if t.starts, err = compileStarts(doc.Starts); err != nil {
		return Table{}, err
	}
	if t.takes, err = compileTakes(doc.Takes); err != nil {
		return Table{}, err
	}
	for _, from := range doc.Breaks.From {
		for _, needle := range []string{from, strings.ToLower(from), strings.ToUpper(from)} {
			if !slices.Contains(t.needles, needle) {
				t.needles = append(t.needles, needle)
			}
		}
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

// compileAll compiles a list of expressions that has to hold one at least.
func compileAll(what string, exprs []string) ([]*regexp.Regexp, error) {
	if len(exprs) == 0 {
		return nil, fmt.Errorf("injections.json: no %s", what)
	}
	var all []*regexp.Regexp
	for i, expr := range exprs {
		rx, err := regexp.Compile(expr)
		if err != nil || expr == "" {
			return nil, fmt.Errorf("injections.json %s[%d]: empty or not an expression: %w", what, i, err)
		}
		all = append(all, rx)
	}
	return all, nil
}

func compileGrouped(what, expr string, needed, optional []string) (*regexp.Regexp, error) {
	rx, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("injections.json %s: %w", what, err)
	}
	if expr == "" || !grouped(rx, needed, optional) {
		return nil, fmt.Errorf("injections.json %s: needs the groups %s, may have %s, and no other",
			what, strings.Join(needed, ", "), strings.Join(optional, ", "))
	}
	return rx, nil
}

// compileStarts compiles how code starts a program: a call whose arguments
// give the program, its arguments or both, or a property set to one of them.
func compileStarts(specs []startSpec) ([]start, error) {
	if len(specs) == 0 {
		return nil, errors.New("injections.json: no starts")
	}
	var all []start
	for i, spec := range specs {
		s := start{program: spec.Program, arguments: spec.Arguments}
		var err error
		switch {
		case (spec.Call == "") == (spec.Set == ""):
			err = errors.New("needs a call or a set, and not both")
		case spec.Program < 0 || spec.Arguments < 0 || spec.Program+spec.Arguments == 0 || spec.Program == spec.Arguments:
			err = errors.New("needs the place of the program, of the arguments or of both, each its own")
		case spec.Set != "" && spec.Program+spec.Arguments != 1:
			err = errors.New("a set gives the program or the arguments, as 1")
		case spec.Call != "":
			s.call, err = regexp.Compile(spec.Call)
		default:
			s.set, err = regexp.Compile(spec.Set)
		}
		if err == nil && spec.With != "" {
			s.with, err = regexp.Compile(spec.With)
		}
		if err != nil {
			return nil, fmt.Errorf("injections.json starts[%d]: %w", i, err)
		}
		all = append(all, s)
	}
	return all, nil
}

func compileTakes(specs []takeSpec) ([]take, error) {
	if len(specs) == 0 {
		return nil, errors.New("injections.json: no takes")
	}
	var all []take
	for i, spec := range specs {
		rx, err := regexp.Compile(spec.Pattern)
		if err != nil {
			return nil, fmt.Errorf("injections.json takes[%d]: %w", i, err)
		}
		if spec.From == "" || spec.Pattern == "" || !grouped(rx, nil, []string{groupName}) {
			return nil, fmt.Errorf("injections.json takes[%d]: needs where the field is from and a pattern with no group but %s", i, groupName)
		}
		all = append(all, take{from: spec.From, rx: rx})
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
	if f.closes, err = regexp.Compile(spec.Closes); err != nil {
		return form{}, fmt.Errorf("closes: %w", err)
	}
	if f.page, err = regexp.Compile(spec.Page); err != nil {
		return form{}, fmt.Errorf("page: %w", err)
	}
	switch {
	case spec.Opens == "" || f.opens.NumSubexp() != 0:
		return form{}, errors.New("opens needs an expression with no group")
	case spec.Closes == "" || f.closes.NumSubexp() != 0:
		return form{}, errors.New("closes needs an expression with no group")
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
	return t.rewritten(text, plus, t.breaks.to)
}

// rewritten is Readable with a line break written as br.
func (t Table) rewritten(text string, plus bool, br string) string {
	if plus {
		text = strings.ReplaceAll(text, "+", " ")
	}
	text = t.breaks.rx.ReplaceAllLiteralString(text, br)
	for _, rw := range t.readable {
		text = rw.rx.ReplaceAllLiteralString(text, rw.to)
	}
	return text
}

// Read returns the code a text injects, and false where it has no line break
// or no form opens: the lines between the opening and the line that takes up
// the rest of the path. Only the first MaxText bytes are read.
func (t Table) Read(text string, plus bool) (Code, bool) {
	code, _, ok := t.read(text, plus)
	return code, ok
}

// ReadQuoted reads the code of a text that may quote a request as a W3C log
// writes it, with "+" for each space: it is read so where the lines of the
// code hold a "+" and no space, and plus then says so.
func (t Table) ReadQuoted(text string) (code Code, plus, ok bool) {
	code, lines, ok := t.read(text, false)
	if joined := strings.Join(lines, ""); ok && strings.Contains(joined, "+") && !strings.Contains(joined, " ") {
		if logged, _, read := t.read(text, true); read {
			return logged, true, true
		}
	}
	return code, false, ok
}

// read returns the code a text injects and the lines the code was read from.
func (t Table) read(text string, plus bool) (Code, []string, bool) {
	if len(text) > MaxText {
		text = cut(text, MaxText, "")
	}
	if !t.Carries(text) {
		return Code{}, nil, false
	}
	lined := t.rewritten(text, plus, "\n")
	for _, f := range t.forms {
		at := f.opens.FindStringIndex(lined)
		if at == nil {
			continue
		}
		c := Code{Form: f.name}
		lines := strings.Split(lined[at[1]:], "\n")
		// The page stands in what is left of the path, where a line holds it.
		rest := lined[at[1]:]
		if last := len(lines) - 1; f.closes.MatchString(strings.TrimSpace(lines[last])) {
			rest, lines = lines[last], lines[:last]
		}
		if page := f.page.FindStringSubmatch(rest); page != nil {
			c.Page = strings.ReplaceAll(page[f.page.SubexpIndex(groupPage)], `\`, "/")
		}
		// The server compiles the path as it stands on disk, where each
		// slash of the request is a backslash: code holds no other slash.
		for i := range lines {
			lines[i] = strings.ReplaceAll(lines[i], "/", `\`)
		}
		statements := t.statements(lines)
		whole := strings.Join(statements, t.breaks.to)
		c.Commands, c.Fed = t.started(statements, whole)
		c.Takes = t.taken(whole)
		// A code that is cut names the whole of it, so that two that begin alike are two.
		if c.Text = whole; len(whole) > maxCode {
			c.Text = cut(whole, maxCode, fmt.Sprintf("%s (%d bytes, SHA-256 %x)", ellipsis, len(whole), sha256.Sum256([]byte(whole))))
		}
		return c, lines, true
	}
	return Code{}, nil, false
}

const ellipsis = "..."

// statements returns what the lines of injected code do: each statement of
// each line, with one space between two words, without the lines that close
// and open what the code stands in.
func (t Table) statements(lines []string) []string {
	var all []string
	for _, line := range lines {
		for _, s := range split(line, ":", true) {
			s = strings.Join(strings.Fields(s), " ")
			if s == "" || slices.ContainsFunc(t.scaffold, func(rx *regexp.Regexp) bool { return rx.MatchString(s) }) {
				continue
			}
			all = append(all, s)
		}
	}
	return all
}

// split cuts code at each of the separators that stands outside a string
// literal and outside brackets. statement says the cut is between statements,
// where ":=" names an argument and cuts nothing.
func split(code, separators string, statement bool) []string {
	var parts []string
	quoted, depth, from := false, 0, 0
	for i := 0; i < len(code); i++ {
		switch c := code[i]; {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth = max(depth-1, 0)
		case depth == 0 && strings.IndexByte(separators, c) >= 0:
			if statement && i+1 < len(code) && code[i+1] == '=' {
				continue
			}
			parts = append(parts, code[from:i])
			from = i + 1
		}
	}
	return append(parts, code[from:])
}

// part is a piece of a value: text the code writes, or a piece it does not.
// Of an open piece, from and name say which field of the request it reads,
// and written is the expression where it reads none.
type part struct {
	text, from, name, written string
	open                      bool
}

// piece is what one call or one property gives of a command line.
type piece struct {
	program, arguments []part
	named              bool
}

// started returns the command lines code starts, in its order, and where
// each line it does not write comes from. Arguments set apart from their
// program, as a property on another statement is, join the program that has none.
func (t Table) started(statements []string, whole string) (commands, fed []string) {
	names := known{vars: map[string]string{}, room: maxRead}
	vars := names.vars
	var starts []start
	for _, s := range t.starts {
		if s.with == nil || s.with.MatchString(whole) {
			starts = append(starts, s)
		}
	}
	var pieces []piece
	for _, s := range statements {
		pieces = append(pieces, t.starting(s, starts, &names)...)
		if m := t.assigns.FindStringSubmatch(s); m != nil {
			name, value := strings.ToLower(m[t.assigns.SubexpIndex(groupName)]), m[t.assigns.SubexpIndex(groupValue)]
			if adds := t.assigns.SubexpIndex(groupAdds); adds > 0 && m[adds] != "" && vars[name] != "" {
				value = "(" + vars[name] + ")&(" + value + ")"
			}
			// Every write of a name copies its value, so one that has grown long grows no more.
			if len(value) <= MaxText {
				vars[name] = value
			}
		}
	}
	var lines [][]part
	open, pending := -1, []part(nil)
	for _, p := range pieces {
		switch {
		case p.named:
			l := p.program
			if p.arguments == nil && pending != nil {
				p.arguments, pending = pending, nil
			}
			open = -1
			if p.arguments != nil {
				l = join(l, p.arguments)
			} else {
				open = len(lines)
			}
			lines = append(lines, l)
		case open >= 0:
			lines[open] = join(lines[open], p.arguments)
			open = -1
		default:
			pending = p.arguments
		}
	}
	for _, l := range lines {
		if len(l) == 0 {
			continue
		}
		// A line whose program the code does not write is no command to read.
		if first := l[0]; first.open {
			from := label(first.from, first.name)
			// A name alone, or an object made on the spot, holds a program set elsewhere.
			if from == "" && !object(first.written) {
				from = cut(first.written, maxWritten, ellipsis)
			}
			if from != "" && !slices.Contains(fed, from) && len(fed) < maxCommands {
				fed = append(fed, from)
			}
			continue
		}
		text := cut(strings.TrimSpace(render(l)), maxCommand, ellipsis)
		if text != "" && len(commands) < maxCommands {
			commands = append(commands, text)
		}
	}
	return commands, fed
}

// object reports whether an expression is a name alone or makes an object:
// what a call is handed where the program is set on the object.
func object(expr string) bool {
	if len(expr) > 4 && strings.EqualFold(expr[:4], "New ") {
		return true
	}
	for _, r := range expr {
		if r != '_' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
			return false
		}
	}
	return true
}

// starting returns what one statement gives of the programs code starts, in
// the order the statement writes them, by the ways that count in the code.
func (t Table) starting(statement string, starts []start, names *known) []piece {
	type found struct {
		at int
		p  piece
	}
	var all []found
	for _, s := range starts {
		rx := s.call
		if rx == nil {
			rx = s.set
		}
		for _, m := range rx.FindAllStringIndex(statement, maxCommands) {
			args := []string{statement[m[1]:]}
			if s.call != nil {
				args = arguments(statement[m[1]:])
			}
			var p piece
			if s.program > 0 && s.program <= len(args) {
				p.program, p.named = t.value(args[s.program-1], names, 0), true
			}
			if s.arguments > 0 && s.arguments <= len(args) {
				p.arguments = t.value(args[s.arguments-1], names, 0)
			}
			if p.named || p.arguments != nil {
				all = append(all, found{at: m[0], p: p})
			}
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].at < all[j].at })
	pieces := make([]piece, len(all))
	for i, f := range all {
		pieces[i] = f.p
	}
	return pieces
}

// arguments returns the arguments of a call, given what follows its opening
// bracket: up to the bracket that closes it, cut at each comma between two.
func arguments(after string) []string {
	quoted, depth := false, 0
	for i := 0; i < len(after); i++ {
		switch c := after[i]; {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')' && depth == 0:
			return split(after[:i], ",", false)
		case c == ')':
			depth--
		}
	}
	return split(after, ",", false)
}

// known is what the statements read so far give a name, and how many more
// bytes of expressions may be read: code that names itself over and over ends.
type known struct {
	vars map[string]string
	room int
}

// value reads an expression as far as the code writes what it gives: a
// string literal, a character by its number, a name given a value earlier,
// and those joined. Anything else is a part left open.
func (t Table) value(expr string, names *known, depth int) []part {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	if names.room -= 16 + len(expr); depth > maxDepth || names.room < 0 {
		return []part{{open: true, written: expr}}
	}
	if joined := split(expr, "&+", false); len(joined) > 1 {
		var all []part
		for _, operand := range joined {
			if all = merge(all, t.value(operand, names, depth+1)); len(all) >= maxParts || size(all) > maxCommand {
				break
			}
		}
		return all
	}
	if s, ok := literal(expr); ok {
		return []part{{text: s}}
	}
	if m := t.character.FindStringSubmatch(expr); m != nil {
		if r, ok := character(m[t.character.SubexpIndex(groupCode)]); ok {
			return []part{{text: string(r)}}
		}
	}
	if inner, ok := bracketed(expr); ok {
		return t.value(inner, names, depth+1)
	}
	if named, ok := names.vars[strings.ToLower(expr)]; ok {
		return t.value(named, names, depth+1)
	}
	from, name := t.from(expr)
	return []part{{open: true, from: from, name: name, written: expr}}
}

// size is how many bytes of text the parts of a value hold.
func size(parts []part) int {
	n := 0
	for _, p := range parts {
		n += len(p.text)
	}
	return n
}

// literal reads a string literal of Visual Basic, which writes a quotation
// mark inside one as two.
func literal(expr string) (string, bool) {
	if len(expr) < 2 || expr[0] != '"' || expr[len(expr)-1] != '"' {
		return "", false
	}
	inner := expr[1 : len(expr)-1]
	if strings.Contains(strings.ReplaceAll(inner, `""`, ""), `"`) {
		return "", false
	}
	return strings.ReplaceAll(inner, `""`, `"`), true
}

// character returns the character a number names, decimal or after &H in hexadecimal.
func character(number string) (rune, bool) {
	base := 10
	if len(number) > 2 && number[0] == '&' {
		number, base = number[2:], 16
	}
	n, err := strconv.ParseInt(number, base, 32)
	if err != nil || n <= 0 || !utf8.ValidRune(rune(n)) {
		return 0, false
	}
	return rune(n), true
}

// bracketed returns what stands inside the one pair of brackets around an expression.
func bracketed(expr string) (string, bool) {
	if len(expr) < 2 || expr[0] != '(' || expr[len(expr)-1] != ')' {
		return "", false
	}
	if args := arguments(expr[1:]); len(strings.Join(args, ",")) != len(expr)-2 {
		return "", false
	}
	return expr[1 : len(expr)-1], true
}

// merge joins the parts of two values, text that follows text as one part.
func merge(all, more []part) []part {
	for _, p := range more {
		if n := len(all); n > 0 && !p.open && !all[n-1].open {
			all[n-1].text += p.text
			continue
		}
		all = append(all, p)
	}
	return all
}

// join puts the arguments after their program, a space between them.
func join(program, arguments []part) []part {
	return merge(merge(slices.Clone(program), []part{{text: " "}}), arguments)
}

// render writes a command line: its text, a part taken from the request as
// {header:name}, and a part the code works out as {?}.
func render(parts []part) string {
	var b strings.Builder
	for _, p := range parts {
		switch {
		case !p.open:
			b.WriteString(p.text)
		case p.from == "":
			b.WriteString("{?}")
		default:
			b.WriteString("{" + strings.ReplaceAll(p.from, " ", "-"))
			if p.name != "" {
				b.WriteString(":" + strings.ReplaceAll(p.name, " ", "_"))
			}
			b.WriteString("}")
		}
	}
	return b.String()
}

// from says where an expression reads the request, such as a header, and
// the name of what it reads there; both are empty where it reads none.
func (t Table) from(expr string) (where, name string) {
	for _, k := range t.takes {
		if m := k.rx.FindStringSubmatch(expr); m != nil {
			return field(k, m)
		}
	}
	return "", ""
}

// field returns where one match of a take reads the request, and the name.
func field(k take, m []string) (where, name string) {
	if at := k.rx.SubexpIndex(groupName); at > 0 {
		name = strings.Join(strings.Fields(m[at]), " ")
	}
	return k.from, name
}

// label names a field of the request, such as "header X-Cmd".
func label(where, name string) string {
	return strings.TrimSpace(where + " " + name)
}

// taken returns the fields of the request code reads, each once.
func (t Table) taken(code string) []string {
	var fields []string
	for _, k := range t.takes {
		for _, m := range k.rx.FindAllStringSubmatch(code, maxTakes) {
			f := label(field(k, m))
			if slices.Contains(fields, f) {
				continue
			}
			if fields = append(fields, f); len(fields) == maxTakes {
				return fields
			}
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

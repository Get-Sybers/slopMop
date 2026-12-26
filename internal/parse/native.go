package parse

import (
	"regexp"
	"slices"
	"strings"
)

// maxNesting bounds how deep a command that launches a command is followed.
const maxNesting = 4

//nolint:gochecknoglobals // constant lookup tables for the cmd.exe lexer
var (
	// nativeNoise are cmd.exe built-ins that say nothing about the intrusion.
	nativeNoise = map[string]bool{
		"echo": true, "rem": true, "title": true, "setlocal": true, "endlocal": true,
		"goto": true, "exit": true, "pause": true, "cls": true,
		"color": true, //nolint:misspell // the cmd.exe command is spelled so
		"shift": true, "pushd": true, "popd": true, "cd": true, "chdir": true,
		"set": true, "else": true, "prompt": true, "ver": true,
	}
	certutilTransforms = map[string]string{
		"decode": "Base64Decode", "encode": "Base64Encode",
		"decodehex": "HexDecode", "encodehex": "HexEncode",
	}

	// hostValues are the options of a PowerShell host that take a value.
	hostValues = []string{"executionpolicy", "ep", "windowstyle", "encodedcommand", "ec", "version", "inputformat", "outputformat", "configurationname", "psconsolefile", "workingdirectory"}

	rxCmdSwitch   = regexp.MustCompile(`(?i)\s/[ck]\s*(.+)$`)
	rxForIn       = regexp.MustCompile(`(?i)\bin\s*\(\s*'([^']+)'\s*\)`)
	rxForDo       = regexp.MustCompile(`(?i)\bdo\s+(.+)$`)
	rxSet         = regexp.MustCompile(`(?i)^set\s+(?:/[ap]\s+)?"?([A-Za-z_]\w*)=([^"]*)"?$`)
	rxNativeRedir = regexp.MustCompile(`(?:^|[^0-9>&^])>>?\s*("[^"]+"|[^\s&|)>]+)`)
	rxElse        = regexp.MustCompile(`(?i)^\)\s*else\b`)
	rxProgram     = regexp.MustCompile(`(?i)^(?:[a-z]:|[%.\\]).*\.(?:exe|com|bat|cmd)$`)
	rxNativeName  = regexp.MustCompile(`^[A-Za-z0-9_.:\\/%~ ()-]+$`)
	rxHasLetter   = regexp.MustCompile(`[A-Za-z]`)
)

// native collects the commands of cmd.exe-style command lines. emit decides
// whether a tool is recorded, so each caller keeps its own de-duplication.
type native struct {
	s    *Script
	emit func(tool string, lineNo int, text string)
	// io is set for a batch file; PowerShell reads its own redirections.
	io bool
}

// ExtractBatch parses a batch file for commands, variables and IO.
func ExtractBatch(text string) Script {
	var s Script
	n := native{s: &s, io: true}
	n.emit = func(tool string, lineNo int, text string) {
		s.Commands = append(s.Commands, Command{Line: lineNo, Tool: tool, Text: truncate(text)})
	}
	// A caret at the end of a line continues the command on the next.
	var command joint
	lines := strings.Split(text, "\n")
	for i, raw := range lines {
		// A remark of several words ends with its line, whatever stands there.
		if words := strings.Fields(raw); !command.open && len(words) > 2 && strings.EqualFold(strings.TrimLeft(words[0], "@"), "rem") {
			continue
		}
		line, lineNo, whole := command.add(raw, i+1, "^", i == len(lines)-1)
		if !whole {
			continue
		}
		line = strings.TrimSpace(strings.TrimLeft(line, "@"))
		lower := strings.ToLower(line)
		if line == "" || strings.HasPrefix(line, ":") || lower == "rem" || strings.HasPrefix(lower, "rem ") {
			continue
		}
		n.line(line, lineNo, 0)
	}
	return s
}

// line records the commands of one command line and of the commands it launches.
func (n native) line(line string, lineNo, depth int) {
	if depth > maxNesting {
		return
	}
	for _, seg := range splitNative(line) {
		n.segment(seg, lineNo, depth)
	}
}

func (n native) segment(seg string, lineNo, depth int) {
	seg = strings.TrimSpace(strings.Trim(strings.TrimSpace(seg), "()@"))
	words := pastDirects(nativeWords(seg))
	lower := make([]string, len(words))
	for i, w := range words {
		lower[i] = strings.ToLower(w.text)
	}
	// from is the command line that begins at a word, as it is written.
	from := func(i int) string {
		if i >= len(words) {
			return ""
		}
		return seg[words[i].at:]
	}
	switch first := firstOf(lower); first {
	case "for":
		// The command of a for loop follows "do"; "in ('...')" runs one too.
		if m := rxForIn.FindStringSubmatch(seg); m != nil {
			n.line(m[1], lineNo, depth+1)
		}
		if m := rxForDo.FindStringSubmatch(seg); m != nil {
			n.line(m[1], lineNo, depth+1)
		}
		return
	case "if":
		n.line(from(afterCondition(lower)), lineNo, depth+1)
		return
	case "else":
		n.line(from(1), lineNo, depth+1)
		return
	case "call", "start":
		i := 1
		for i < len(words) && (lower[i] == "" || strings.HasPrefix(lower[i], "/")) {
			i++
		}
		// start takes a quoted window title before the command.
		if first == "start" && i+1 < len(words) && strings.Contains(lower[i], " ") {
			i++
		}
		n.line(from(i), lineNo, depth+1)
		return
	}
	if n.io {
		if m := rxSet.FindStringSubmatch(seg); m != nil {
			n.s.Variables = append(n.s.Variables, Variable{Line: lineNo, Name: m[1], Value: m[2]})
		}
		for _, m := range rxNativeRedir.FindAllStringSubmatch(seg, -1) {
			if f := stripQuotes(m[1]); !strings.EqualFold(f, "nul") {
				n.s.Writes = append(n.s.Writes, f)
			}
		}
	}
	if len(words) == 0 {
		return
	}
	// A bracket that ends the block the command stands in is no part of its name.
	word := strings.TrimRight(words[0].text, ")")
	if !rxNativeName.MatchString(word) || !rxHasLetter.MatchString(word) || strings.ContainsAny(word[:1], "-/:") {
		return
	}
	tool := strings.ToLower(BaseName(word))
	if tool == "" || nativeNoise[tool] {
		return
	}
	n.emit(tool, lineNo, seg)
	n.transforms(tool, lower, seg, lineNo)
	n.launched(tool, words, lower, seg, lineNo, depth)
}

func firstOf(words []string) string {
	if len(words) == 0 {
		return ""
	}
	return words[0]
}

// pastDirects leaves out the redirections a command begins with, as ">nul 2>&1" is.
func pastDirects(words []nativeWord) []nativeWord {
	for len(words) > 0 {
		op := rxDirects.FindString(words[0].text)
		switch {
		case op == "":
			return words
		// An operator that stands alone is followed by its file.
		case op == words[0].text && len(words) > 1:
			words = words[2:]
		default:
			words = words[1:]
		}
	}
	return nil
}

// afterCondition returns the place among the words of an if of the first one after its test.
func afterCondition(lower []string) int {
	i := 1
	for i < len(lower) && (lower[i] == "/i" || lower[i] == "not") {
		i++
	}
	switch {
	case i >= len(lower):
		return i
	case lower[i] == "exist" || lower[i] == "defined" || lower[i] == "errorlevel":
		return i + 2
	case strings.Contains(lower[i], "=="):
		return i + 1
	default:
		return i + 3
	}
}

// transforms notes what certutil does to a file besides fetching it.
func (n native) transforms(tool string, lower []string, seg string, lineNo int) {
	if strings.TrimSuffix(tool, ".exe") != "certutil" {
		return
	}
	for _, w := range lower[1:] {
		if method, ok := certutilTransforms[strings.TrimLeft(w, "-/")]; ok && w != strings.TrimLeft(w, "-/") {
			n.s.Transforms = append(n.s.Transforms, Transform{Line: lineNo, Method: method, Text: truncate(seg)})
		}
	}
}

// launched follows a command that names another command to run.
func (n native) launched(tool string, words []nativeWord, lower []string, seg string, lineNo, depth int) {
	after := func(flag string) string {
		for i, w := range lower {
			if w == flag && i+1 < len(words) {
				return words[i+1].text
			}
		}
		return ""
	}
	switch strings.TrimSuffix(tool, ".exe") {
	case "cmd", "%comspec%":
		if m := rxCmdSwitch.FindStringSubmatch(seg); m != nil {
			n.line(givenToCmd(strings.TrimSpace(m[1])), lineNo, depth+1)
		}
	case "powershell", "pwsh":
		if i := givenInline(lower); i < len(words) {
			inline := words[i].text
			// Several words are the command as they stand.
			if i+1 < len(words) {
				inline = seg[words[i].at:]
			}
			n.powershell(inline, lineNo, depth+1)
		}
	case "schtasks":
		n.line(after("/tr"), lineNo, depth+1)
	case "forfiles":
		n.line(after("/c"), lineNo, depth+1)
	case "wmic":
		for i := 0; i+3 < len(lower); i++ {
			if lower[i] == "process" && lower[i+1] == "call" && lower[i+2] == "create" {
				n.line(words[i+3].text, lineNo, depth+1)
			}
		}
	}
}

// givenToCmd takes the quotes off what follows /c as cmd.exe does: the first
// and the last of the line, but for two that stand around the path of a program.
func givenToCmd(text string) string {
	last := strings.LastIndexByte(text, '"')
	if !strings.HasPrefix(text, `"`) || strings.Count(text, `"`) == 2 && rxProgram.MatchString(text[1:last]) {
		return text
	}
	if last == 0 {
		return text[1:]
	}
	return text[1:last] + text[last+1:]
}

// givenInline returns the place among the words of a PowerShell host of the
// command it is given: after -Command in any of its abbreviations, or the first
// word that is no option. It is past the last where a script or nothing is given.
func givenInline(lower []string) int {
	for i := 1; i < len(lower); i++ {
		option := strings.TrimLeft(lower[i], "-/")
		starts := func(name string) bool { return option != "" && strings.HasPrefix(name, option) }
		switch {
		case option == lower[i]:
			return i
		case starts("command"):
			return i + 1
		case starts("file"):
			return len(lower)
		case slices.ContainsFunc(hostValues, starts):
			i++
		}
	}
	return len(lower)
}

// powershell records the commands of a PowerShell command given inline.
func (n native) powershell(inline string, lineNo, depth int) {
	if depth > maxNesting {
		return
	}
	inner := ExtractPowerShell(inline)
	for _, c := range inner.Commands {
		n.emit(c.Tool, lineNo, c.Text)
	}
	for _, t := range inner.Transforms {
		t.Line = lineNo
		n.s.Transforms = append(n.s.Transforms, t)
	}
}

// splitNative cuts a command line at &, &&, || and |, and at the else that
// follows a closing bracket, outside double quotes.
func splitNative(line string) []string {
	var segs []string
	start, quoted := 0, false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '^' && !quoted:
			i++
		case c == '"':
			quoted = !quoted
		case (c == '&' || c == '|') && !quoted:
			// "2>&1" joins two streams; it does not end the command.
			if c == '&' && i > 0 && line[i-1] == '>' {
				continue
			}
			segs = append(segs, line[start:i])
			if i+1 < len(line) && line[i+1] == c {
				i++
			}
			start = i + 1
		case c == ')' && !quoted:
			if otherwise := rxElse.FindString(line[i:]); otherwise != "" {
				segs = append(segs, line[start:i])
				start = i + len(otherwise)
				i = start - 1
			}
		}
	}
	return append(segs, line[start:])
}

// nativeWords splits a command at white space outside double quotes and drops
// the quotes; a backslash before a quote keeps it, as the programs read their
// arguments. A caret stands for the character after it, and a redirection is a word of its own.
func nativeWords(seg string) []nativeWord {
	var words []nativeWord
	var buf strings.Builder
	quoted, open, at := false, false, 0
	flush := func() {
		if open {
			words = append(words, nativeWord{buf.String(), at})
			buf.Reset()
			open = false
		}
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if !open {
			at = i
		}
		switch {
		case c == '\\':
			// Before a quote two backslashes are one, and one left over keeps the quote.
			run := len(seg[i:]) - len(strings.TrimLeft(seg[i:], `\`))
			if i += run - 1; i+1 < len(seg) && seg[i+1] == '"' {
				buf.WriteString(seg[i+1-run/2-run%2 : i+1-run%2])
				open = true
				if run%2 == 1 {
					buf.WriteByte('"')
					i++
				}
				continue
			}
			buf.WriteString(seg[i+2-run : i+1])
		case c == '"':
			quoted, open = !quoted, true
			continue
		case quoted:
		case c == ' ' || c == '\t':
			flush()
			continue
		case c == '^' && i+1 < len(seg):
			i++
			c = seg[i]
		case c == '<' || c == '>':
			// A digit before the sign is the stream it directs, and ">>" and ">&" are one sign.
			if n := buf.String(); len(n) != 1 || n[0] < '0' || n[0] > '9' {
				flush()
				at = i
			}
			for ; i+1 < len(seg) && strings.IndexByte("<>&", seg[i+1]) >= 0; i++ {
				buf.WriteByte(c)
				c = seg[i+1]
			}
		}
		buf.WriteByte(c)
		open = true
	}
	flush()
	return words
}

// nativeWord is one word of a command of cmd.exe, and where it begins there.
type nativeWord struct {
	text string
	at   int
}

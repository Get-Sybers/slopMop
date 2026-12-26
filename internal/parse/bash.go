package parse

import (
	"regexp"
	"slices"
	"strings"
)

//nolint:gochecknoglobals // constant lookup tables for the bash lexer
var (
	keywords = map[string]bool{
		"if": true, "then": true, "else": true, "elif": true,
		"do": true, "done": true, "for": true, "while": true,
		"until": true, "case": true, "esac": true, "fi": true,
		"in": true, "function": true, "{": true, "}": true,
		"!": true, "select": true,
	}
	// wrappers run the command after them. Each stands with its options that take a value.
	wrappers = map[string]string{ //nolint:gosec // G101: sshpass is the name of a program.
		"sudo":  "-u -g -h -p -C -D -R -r -t -T -U --user --group --host --prompt --chdir --chroot --other-user",
		"nohup": "", "env": "-u -C --unset --chdir", "timeout": "-s -k --signal --kill-after",
		"xargs": "-a -d -E -I -L -n -P -s --arg-file --delimiter --max-args --max-lines --max-procs",
		"exec":  "-a", "command": "", "coproc": "", "time": "-f -o",
		"proxychains": "-f", "proxychains4": "-f", "torsocks": "-u -p -a -P",
		"stdbuf": "-i -o -e", "nice": "-n", "sshpass": "-p -f -d -P",
		"doas": "-u -C", "setsid": "", "watch": "-n --interval", "ionice": "-c -n",
	}
	// alone are the wrappers that are a command of their own where they run no other.
	alone = map[string]bool{"env": true, "sudo": true, "doas": true}
	noise = map[string]bool{
		"echo": true, "printf": true, "cd": true, "set": true,
		"shopt": true, "true": true, "false": true, "test": true,
		"[": true, "[[": true, "wait": true, "trap": true,
		"shift": true, "return": true, "exit": true, "break": true,
		"continue": true, "let": true, "read": true,
		"mapfile": true, "readarray": true, ":": true, "unset": true,
		// What follows these is a name.
		"export": true, "declare": true, "typeset": true, "local": true, "readonly": true,
	}
	outFlags = map[string]bool{
		"-o": true, "-oN": true, "-oG": true, "-oX": true, "-oA": true,
		"--output": true, "--output-file": true, "--outfile": true,
		"--log": true, "--logfile": true, "--log-file": true,
		"-out": true, "--out": true,
	}
	readCmds = map[string]bool{
		"cat": true, "awk": true, "head": true, "tail": true,
		"cut": true, "sort": true, "grep": true, "wc": true,
	}

	rxAssign  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(\+?=)(.*)$`)
	rxInputRe = regexp.MustCompile(`<\s+(\S+)`)
	// rxFunction is the head of a function, and rxLeads the words that lead a command in.
	rxFunction = regexp.MustCompile(`^(?:function\s+[^\s(){}]+\s*(?:\(\s*\))?|[A-Za-z_][\w.:-]*\s*\(\s*\))\s*`)
	rxLeads    = regexp.MustCompile(`^(?:(?:if|then|else|elif|do|while|until|coproc|!|time(?:\s+-p)?)\s+)+`)
	// rxArray is an array that is given items, from its opening bracket.
	rxArray = regexp.MustCompile(`^(?:(?:export|declare|typeset|local|readonly)\s+(?:-\w+\s+)*)?[A-Za-z_]\w*\+?=\(`)
	// rxDirects is a redirection a word begins with, and rxName a name that quotes may stand around.
	rxDirects = regexp.MustCompile(`^(?:[0-9]*|&|\{\w+\})(?:<<<|<<-?|<>|>>|>\||[<>]&|[<>])`)
	rxName    = regexp.MustCompile(`^[\w./+-]+$`)

	bashTransformCmds = map[string]string{
		"base64":  "Base64",
		"b64":     "Base64",
		"xxd":     "HexEncode",
		"od":      "HexEncode",
		"hexdump": "HexEncode",
		"gzip":    "GZip",
		"gunzip":  "GZip",
		"zcat":    "GZip",
		"xz":      "XZ",
		"bzip2":   "BZip2",
		"bunzip2": "BZip2",
		"lz4":     "LZ4",
		"zstd":    "Zstd",
		"gpg":     "GPG",
	}
	rxOpenSSLEnc = regexp.MustCompile(`(?i)\bopenssl\s+(?:enc|aes|des|bf|rc[24])`)
)

// ExtractBash parses a bash script by line to find commands, variables and IO.
func ExtractBash(text string) Script {
	var s Script
	seen := map[string]bool{}
	lines := strings.Split(text, "\n")
	var hereEnd string
	var command joint
	// listing says that the lines are the items of an array.
	listing := false

	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if hereEnd != "" {
			if line == hereEnd {
				hereEnd = ""
			}
			continue
		}
		if !command.open && (line == "" || strings.HasPrefix(line, "#")) {
			continue
		}
		line, lineNo, whole := command.add(raw, i+1, `\`, i == len(lines)-1)
		if !whole {
			continue
		}
		line = uncommented(line)
		hereEnd = hereDelimiter(line)

		extractBashVars(line, lineNo, &s)
		extractBashRedirections(line, &s, seen)
		extractBashReads(line, 0, &s, seen)
		if start := len(rxArray.FindString(line)); listing || start > 0 {
			// The items of an array are data; what is run to make one is not.
			end := closing(line, start, '(')
			_, inners := substitutions(line[start:end])
			for _, inner := range inners {
				bashCommands(inner, lineNo, 1, &s)
			}
			listing = end == len(line)
			line = strings.TrimSpace(line[min(end+1, len(line)):])
		}
		extractBashCommands(line, lineNo, &s)
		extractBashTransforms(line, lineNo, &s)
	}
	return s
}

func extractBashVars(line string, lineNo int, s *Script) {
	work := line
	for _, kw := range []string{"export ", "declare ", "typeset ", "local ", "readonly "} {
		if strings.HasPrefix(work, kw) {
			work = strings.TrimPrefix(work, kw)
			work = strings.TrimLeft(work, "- ")
			for len(work) > 0 && work[0] == '-' {
				sp := strings.IndexByte(work, ' ')
				if sp < 0 {
					return
				}
				work = strings.TrimSpace(work[sp+1:])
			}
			break
		}
	}
	m := rxAssign.FindStringSubmatch(work)
	if m == nil {
		return
	}
	name := m[1]
	val := strings.TrimSpace(m[3])
	val = stripQuotes(val)
	if strings.HasPrefix(val, "(") && strings.HasSuffix(val, ")") {
		val = val[1 : len(val)-1]
	}
	s.Variables = append(s.Variables, Variable{Line: lineNo, Name: name, Value: val})
}

func extractBashRedirections(line string, s *Script, seen map[string]bool) {
	addWrite := func(f string) {
		f = stripQuotes(f)
		f = trimVarExpansion(f)
		if f != "" && !strings.HasPrefix(f, "/dev/") && !seen[f] {
			seen[f] = true
			s.Writes = append(s.Writes, f)
		}
	}

	var q shell
	for i := 0; i < len(line); {
		next, bare := q.step(line, i)
		if bare && line[i] == '>' {
			// The file is the word after the operator, whatever space stands between.
			for next < len(line) && strings.IndexByte(">| \t", line[next]) >= 0 {
				next++
			}
			file := bareWord(line[next:])
			addWrite(file)
			next += len(file)
		}
		i = next
	}

	for _, seg := range splitPipe(line) {
		seg = strings.TrimSpace(seg)
		words := shellWords(seg)
		if len(words) >= 2 {
			cmd := strings.ToLower(BaseName(words[0]))
			if cmd == "tee" {
				for k := 1; k < len(words); k++ {
					w := words[k]
					if w == "-a" || w == "--append" || strings.HasPrefix(w, "-") {
						continue
					}
					addWrite(w)
					break
				}
			}
		}
		for k := 0; k < len(words)-1; k++ {
			if outFlags[words[k]] {
				addWrite(words[k+1])
			}
		}
	}
}

func extractBashReads(line string, depth int, s *Script, seen map[string]bool) {
	if depth > maxNesting {
		return
	}
	addRead := func(f string) {
		f = stripQuotes(f)
		f = trimVarExpansion(f)
		key := "r:" + f
		if f != "" && !strings.HasPrefix(f, "-") && looksLikeFile(f) && !seen[key] {
			seen[key] = true
			s.Reads = append(s.Reads, f)
		}
	}
	if m := rxInputRe.FindStringSubmatch(line); m != nil {
		addRead(m[1])
	}
	for _, seg := range splitPipe(line) {
		seg = strings.TrimSpace(seg)
		words := shellWords(seg)
		if len(words) < 2 {
			continue
		}
		cmd := strings.ToLower(BaseName(words[0]))
		if !readCmds[cmd] {
			continue
		}
		skip := map[int]bool{}
		for k := 1; k < len(words); k++ {
			if strings.HasPrefix(words[k], "-") && k+1 < len(words) && !strings.HasPrefix(words[k+1], "-") {
				skip[k+1] = true
				k++
			}
		}
		for k := 1; k < len(words); k++ {
			if skip[k] || strings.HasPrefix(words[k], "-") {
				continue
			}
			if looksLikeFile(words[k]) {
				addRead(words[k])
			}
		}
	}
	_, inners := substitutions(line)
	for _, inner := range inners {
		extractBashReads(inner, depth+1, s, seen)
	}
}

func extractBashCommands(line string, lineNo int, s *Script) {
	bashCommands(line, lineNo, 0, s)
}

// bashCommands records the commands of a line and of the commands they
// launch: a subshell, a command substitution, a string handed to a shell.
func bashCommands(line string, lineNo, depth int, s *Script) {
	if depth > maxNesting {
		return
	}
	for _, seg := range splitSegments(unlabelled(line)) {
		seg = unlabelled(strings.TrimSpace(seg))
		body := strings.TrimPrefix(seg, rxLeads.FindString(seg))
		if head := rxFunction.FindString(body); head != "" {
			body = body[len(head):]
			seg = body
		}
		if inner, rest, ok := unwrapGroup(body); ok {
			bashCommands(inner, lineNo, depth+1, s)
			seg = rest
		}
		if seg == "" {
			continue
		}
		masked, inners := substitutions(seg)
		words := shellWords(masked)
		if tool, at := findToolAt(words); tool != "" {
			s.Commands = append(s.Commands, Command{Line: lineNo, Tool: tool, Text: truncate(seg)})
			bashLaunched(tool, words[at+1:], lineNo, depth, s)
		}
		for _, inner := range inners {
			bashCommands(inner, lineNo, depth+1, s)
		}
	}
}

// unlabelled takes the label of a case off a command: one word, or several
// with "|" between them, before a closing bracket that nothing opened.
func unlabelled(line string) string {
	if !strings.Contains(line, ")") {
		return line
	}
	var q shell
	for i := 0; i < len(line); {
		free := q.free()
		next, bare := q.step(line, i)
		if bare && line[i] == ')' && free {
			label := strings.TrimSpace(line[:i])
			label = strings.TrimPrefix(label, rxLeads.FindString(label))
			label = strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(label, rxCase.FindString(label))), "(")
			if bareWord(strings.ReplaceAll(label, "|", "_")) != strings.ReplaceAll(label, "|", "_") {
				return line
			}
			return strings.TrimSpace(line[next:])
		}
		i = next
	}
	return line
}

// unwrapGroup returns what a subshell "( ... )" or a group "{ ...; }" holds, and
// what follows it: a redirection may. One that is not closed runs to the end of the line.
func unwrapGroup(seg string) (inner, rest string, ok bool) {
	if (!strings.HasPrefix(seg, "(") || strings.HasPrefix(seg, "((")) && !strings.HasPrefix(seg, "{ ") {
		return "", "", false
	}
	end := closing(seg, 1, seg[0])
	return strings.TrimSpace(seg[1:end]), strings.TrimSpace(seg[min(end+1, len(seg)):]), true
}

// substitutions returns the commands a segment runs for what they put out or
// take in: the inside of each $( ... ), <( ... ) and >( ... ) and of each pair of
// backticks. masked is the segment with "$_" for each, so no word of one is read as a tool.
func substitutions(seg string) (masked string, found []string) {
	var b strings.Builder
	inSingle, inDouble, from := false, false, 0
	take := func(start, open, end int) (next int) {
		b.WriteString(seg[from:start])
		b.WriteString("$_")
		found = append(found, seg[open:end])
		from = min(end+1, len(seg))
		return from
	}
	for i := 0; i < len(seg); {
		next, bracket := i+1, i+1 < len(seg) && seg[i+1] == '('
		switch c := seg[i]; {
		case inSingle:
			inSingle = c != '\''
		case c == '\\':
			next = i + 2
		case c == '\'' && !inDouble:
			inSingle = true
		case c == '"':
			inDouble = !inDouble
		case c == '`':
			end := len(seg)
			if n := strings.IndexByte(seg[i+1:], '`'); n >= 0 {
				end = i + 1 + n
			}
			next = take(i, i+1, end)
		// "$((" is arithmetic, and a command that is not closed runs to the end of the line.
		case c == '$' && bracket && !strings.HasPrefix(seg[i+1:], "(("), (c == '<' || c == '>') && bracket && !inDouble:
			next = take(i, i+2, closing(seg, i+2, '('))
		}
		i = next
	}
	if len(found) == 0 {
		return seg, nil
	}
	b.WriteString(seg[from:])
	return b.String(), found
}

//nolint:gochecknoglobals // constant lookup tables for the bash lexer
var (
	shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "ash": true, "su": true}
	// sshValueFlags are the ssh options that take a value, which is not the host.
	sshValueFlags = map[string]bool{
		"-b": true, "-c": true, "-D": true, "-E": true, "-e": true, "-F": true, "-I": true, "-i": true,
		"-J": true, "-L": true, "-l": true, "-m": true, "-O": true, "-o": true, "-p": true, "-Q": true,
		"-R": true, "-S": true, "-W": true, "-w": true,
	}
	rxShellFlagC = regexp.MustCompile(`^-[A-Za-z]*c$`)
)

// bashLaunched follows a command that names another command to run.
func bashLaunched(tool string, args []string, lineNo, depth int, s *Script) {
	after := func(match func(string) bool) string {
		for i, a := range args {
			if match(a) && i+1 < len(args) {
				return stripQuotes(args[i+1])
			}
		}
		return ""
	}
	switch {
	case shells[tool]:
		bashCommands(after(rxShellFlagC.MatchString), lineNo, depth+1, s)
	case tool == "eval":
		bashCommands(unquoted(args), lineNo, depth+1, s)
	case tool == "ssh":
		bashCommands(remoteCommand(args), lineNo, depth+1, s)
	case tool == "find":
		for i := 0; i < len(args); i++ {
			if a := args[i]; a == "-exec" || a == "-execdir" || a == "-ok" || a == "-okdir" {
				// What one -exec runs is not read again as a -exec of the same find.
				run := untilTerminator(args[i+1:])
				bashCommands(requoted(run), lineNo, depth+1, s)
				i += len(run)
			}
		}
	case tool == "kubectl" || tool == "docker" || tool == "podman":
		bashCommands(containerCommand(args), lineNo, depth+1, s)
	case strings.HasPrefix(tool, "python") && depth < maxNesting:
		if code := after(func(a string) bool { return a == "-c" }); code != "" {
			inline := extractPython(code, depth+1)
			for _, c := range inline.Commands {
				c.Line = lineNo
				s.Commands = append(s.Commands, c)
			}
		}
	}
}

// unquoted joins words as ssh and eval do, which read them again as one line.
func unquoted(words []string) string {
	plain := make([]string, len(words))
	for i, w := range words {
		plain[i] = stripQuotes(w)
	}
	return strings.Join(plain, " ")
}

// requoted joins words that are handed on as they are, each still one word.
func requoted(words []string) string {
	whole := make([]string, len(words))
	for i, w := range words {
		if whole[i] = stripQuotes(w); strings.ContainsAny(whole[i], " \t;&|<>()'\"`$\\#") {
			whole[i] = `"` + quoting.Replace(whole[i]) + `"`
		}
	}
	return strings.Join(whole, " ")
}

// remoteCommand returns what ssh is asked to run: the words after the host.
func remoteCommand(args []string) string {
	for i := 0; i < len(args); i++ {
		switch {
		case sshValueFlags[args[i]]:
			i++
		case strings.HasPrefix(args[i], "-"):
		default:
			return unquoted(args[i+1:])
		}
	}
	return ""
}

// untilTerminator returns the words of the command find runs, up to its ";" or "+".
func untilTerminator(args []string) []string {
	for i, a := range args {
		if a == ";" || a == "+" {
			return args[:i]
		}
	}
	return args
}

// containerCommand returns the command run inside a container: what
// follows "--", or what follows the container of "exec".
func containerCommand(args []string) string {
	for i, a := range args {
		if a == "--" {
			return requoted(args[i+1:])
		}
	}
	for i, a := range args {
		if a != "exec" {
			continue
		}
		for j := i + 1; j < len(args); j++ {
			if !strings.HasPrefix(args[j], "-") {
				return requoted(args[j+1:])
			}
		}
	}
	return ""
}

func findTool(words []string) string {
	tool, _ := findToolAt(words)
	return tool
}

// findToolAt returns the command a list of words runs and its position.
func findToolAt(words []string) (string, int) {
	// The words of "for NAME in LIST" are data, not a command, and those of arithmetic too.
	if len(words) > 0 && (words[0] == "for" || words[0] == "select" || strings.HasPrefix(words[0], "((")) {
		return "", 0
	}
	last, at := "", 0
	for i := 0; i < len(words); i++ {
		w := words[i]
		if op := rxDirects.FindString(w); op != "" {
			// An operator that stands alone is followed by its file.
			if op == w {
				i++
			}
			continue
		}
		if m := rxAssign.FindStringSubmatch(w); m != nil {
			// The items of an array are data.
			for strings.HasPrefix(m[3], "(") && !strings.HasSuffix(words[i], ")") && i+1 < len(words) {
				i++
			}
			continue
		}
		if strings.HasPrefix(w, "-") {
			if slices.Contains(strings.Fields(wrappers[last]), w) {
				i++
			}
			// "command -v" says where a command is and does not run it.
			if last == "command" && (w == "-v" || w == "-V") {
				return last, at
			}
			continue
		}
		name := commandName(w, i+1 < len(words))
		if name == "" || keywords[name] {
			continue
		}
		if noise[name] {
			return "", 0
		}
		if _, runs := wrappers[name]; runs {
			last, at = name, i
			continue
		}
		return name, i
	}
	if alone[last] {
		return last, at
	}
	return "", 0
}

// commandName returns the name of the command a word is, and nothing for a
// word that is data. Quotes around a name change nothing, but a quoted word
// that is no name, or that stands alone as an item of a list does, is data.
func commandName(w string, more bool) string {
	if cut := strings.IndexAny(w, "<>;"); cut > 0 && !strings.ContainsAny(w[:cut], "\"'") {
		w = w[:cut]
	}
	if bare := unquoting.Replace(w); bare != w {
		if !rxName.MatchString(bare) || !more && (w[0] == '"' || w[0] == '\'') && !strings.Contains(bare, "/") {
			return ""
		}
		w = bare
	}
	// A word of one letter is data, but for w, which lists who is signed in.
	if strings.HasPrefix(w, "$") || !hasLetter(w) || len(w) < 2 && w != "w" {
		return ""
	}
	name := strings.ToLower(BaseName(w))
	if w[0] >= '0' && w[0] <= '9' && !strings.HasPrefix(name, "7z") {
		return ""
	}
	return name
}

func hasLetter(s string) bool {
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func extractBashTransforms(line string, lineNo int, s *Script) {
	for _, seg := range splitPipe(line) {
		seg = strings.TrimSpace(seg)
		words := shellWords(seg)
		if len(words) == 0 {
			continue
		}
		cmd := strings.ToLower(BaseName(words[0]))
		if method, ok := bashTransformCmds[cmd]; ok {
			s.Transforms = append(s.Transforms, Transform{
				Line: lineNo, Method: method, Text: truncate(seg),
			})
		}
	}
	if rxOpenSSLEnc.MatchString(line) {
		s.Transforms = append(s.Transforms, Transform{
			Line: lineNo, Method: "OpenSSLEncrypt", Text: truncate(line),
		})
	}
}

package parse

import (
	"regexp"
	"slices"
	"strings"
)

// shell follows the quotes and the brackets of a line of a shell. within holds
// those a place stands in, the innermost last, and inCase for a case.
type shell struct{ within []byte }

const inCase = 'c'

// rxCase is the head of a case, whose labels end in a bracket that nothing opened.
var rxCase = regexp.MustCompile(`^case\s+\S+\s+in\b`)

func (q *shell) in() byte {
	if len(q.within) == 0 {
		return 0
	}
	return q.within[len(q.within)-1]
}

// step takes in the byte at i, and returns the place of the next one and
// whether this one stands bare: not escaped and in no quotes. What stands in
// "$( ... )" or in backticks is a command and is bare, in double quotes too.
func (q *shell) step(line string, i int) (next int, bare bool) {
	c, in := line[i], q.in()
	switch {
	case in == '\'':
		if c == '\'' {
			q.within = q.within[:len(q.within)-1]
		}
		return i + 1, false
	case c == '\\':
		return i + 2, false
	case c == '"' && in == '"':
		q.within = q.within[:len(q.within)-1]
		return i + 1, false
	case c == '`' && in == '`':
		q.within = q.within[:len(q.within)-1]
	case c == '`', c == '(' && i > 0 && line[i-1] == '$':
		q.within = append(q.within, c)
	case in == '"':
		return i + 1, false
	case c == '"' || c == '\'':
		q.within = append(q.within, c)
		return i + 1, false
	case c == '(' || c == '{':
		q.within = append(q.within, c)
	case c == ')' && in != inCase:
		// A bracket closes none that stands outside its quotes.
		for at := len(q.within) - 1; at >= 0 && q.within[at] != '"' && q.within[at] != '`'; at-- {
			if q.within[at] == '(' {
				q.within = q.within[:at]
				break
			}
		}
	case c == '}' && in == '{':
		q.within = q.within[:len(q.within)-1]
	case c == 'c' && begins(line, i) && rxCase.MatchString(line[i:]):
		q.within = append(q.within, inCase)
	case c == 'e' && in == inCase && begins(line, i) && strings.HasPrefix(line[i:], "esac"):
		q.within = q.within[:len(q.within)-1]
	}
	return i + 1, true
}

// begins reports whether a word begins at a place of a line.
func begins(line string, i int) bool {
	return i == 0 || strings.IndexByte(" \t;&|(", line[i-1]) >= 0
}

// free reports that a place stands in no quotes and in no brackets.
func (q *shell) free() bool {
	return !slices.ContainsFunc(q.within, func(c byte) bool { return c != inCase })
}

// closing returns the place of the bracket that closes one opened before
// start, and the length of the line where none does.
func closing(line string, start int, open byte) int {
	q := shell{within: []byte{open}}
	for i := start; i < len(line); {
		next, _ := q.step(line, i)
		if len(q.within) == 0 {
			return i
		}
		i = next
	}
	return len(line)
}

// uncommented cuts off the comment a line ends in: from a bare # that begins a word.
func uncommented(line string) string {
	if !strings.Contains(line, "#") {
		return line
	}
	var q shell
	for i := 0; i < len(line); {
		next, bare := q.step(line, i)
		if bare && line[i] == '#' && (begins(line, i) || line[i-1] == ')') {
			return strings.TrimRight(line[:i], " \t")
		}
		i = next
	}
	return line
}

// hereDelimiter returns the word that ends the here-document a line opens. It
// is empty for a line that opens none: << in quotes or in arithmetic, where it
// is a shift, and <<< open none.
func hereDelimiter(line string) string {
	if !strings.Contains(line, "<<") {
		return ""
	}
	line = blankArithmetic(line)
	var q shell
	for i := 0; i < len(line); {
		next, bare := q.step(line, i)
		switch {
		case !bare || !strings.HasPrefix(line[i:], "<<"):
		case strings.HasPrefix(line[i:], "<<<"):
			next = i + 3
		default:
			word := bareWord(strings.TrimLeft(strings.TrimPrefix(line[i+2:], "-"), " \t"))
			// The line that ends the document is compared without the space around it.
			return strings.TrimSpace(strings.ReplaceAll(unquoting.Replace(word), `\`, ""))
		}
		i = next
	}
	return ""
}

// unquoting takes the quotes out of a word.
//
//nolint:gochecknoglobals // a constant replacer
var unquoting = strings.NewReplacer(`"`, "", "'", "")

// quoting escapes what double quotes leave with a meaning of its own.
//
//nolint:gochecknoglobals // a constant replacer
var quoting = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`")

// blankArithmetic writes spaces over "(( ... ))".
func blankArithmetic(line string) string {
	out := []byte(line)
	for i := 0; i+1 < len(out); i++ {
		if out[i] != '(' || out[i+1] != '(' {
			continue
		}
		depth := 0
		j := i
		for ; j < len(out); j++ {
			switch out[j] {
			case '(':
				depth++
			case ')':
				depth--
			}
			out[j] = ' '
			if depth == 0 {
				break
			}
		}
		i = j
	}
	return string(out)
}

// bareWord returns the word a text begins with, its quotes with it: it ends
// at a bare space, separator, bracket or redirection.
func bareWord(text string) string {
	var q shell
	for i := 0; i < len(text); {
		next, bare := q.step(text, i)
		if bare && strings.IndexByte(" \t\n;&|<>()", text[i]) >= 0 {
			return text[:i]
		}
		i = next
	}
	return text
}

// splitAt cuts a line at each separator that stands bare and in no brackets.
// cuts says whether the byte at a place is one, and how many bytes it takes.
func splitAt(line string, cuts func(line string, i int) int) []string {
	var segs []string
	var q shell
	start := 0
	for i := 0; i < len(line); {
		next, bare := q.step(line, i)
		if bare && q.free() {
			if n := cuts(line, i); n > 0 {
				segs = append(segs, line[start:i])
				next, start = i+n, i+n
			}
		}
		i = next
	}
	return append(segs, line[start:])
}

// splitSegments cuts a line into the commands it runs one after another.
func splitSegments(line string) []string {
	return splitAt(line, func(line string, i int) int {
		before, after := byte(0), byte(0)
		if i > 0 {
			before = line[i-1]
		}
		if i+1 < len(line) {
			after = line[i+1]
		}
		switch c := line[i]; {
		case c != '|' && c != ';' && c != '&':
			return 0
		// "2>&1", "<&3" and "&>" direct a stream and end no command.
		case c == '&' && (before == '>' || before == '<' || after == '>'):
			return 0
		case after == '|' || after == '&':
			return 2
		}
		return 1
	})
}

// splitPipe cuts a line at each pipe.
func splitPipe(line string) []string {
	return splitAt(line, func(line string, i int) int {
		if line[i] != '|' || i+1 < len(line) && line[i+1] == '|' || i > 0 && line[i-1] == '|' {
			return 0
		}
		return 1
	})
}

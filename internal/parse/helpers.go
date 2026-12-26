package parse

import (
	"strings"
	"unicode/utf8"
)

const maxText = 200

// truncate cuts a text to maxText bytes, never inside a rune.
func truncate(s string) string {
	if len(s) <= maxText {
		return s
	}
	end := maxText
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// joint puts a command together that runs over several lines, each but the
// last ending in a mark: a backslash in a shell, a caret in a batch file.
type joint struct {
	line   strings.Builder
	first  int
	open   bool
	spaced bool
}

// add takes in a line and its number. It returns the command and the number of
// its first line once a line without the mark, or the last of the text, ends it.
func (j *joint) add(raw string, number int, mark string, last bool) (line string, first int, whole bool) {
	if !j.open {
		j.line.Reset()
		j.first, j.spaced = number, false
	}
	raw = strings.TrimSuffix(raw, "\r")
	// A mark that another escapes is a character of the line.
	marked := (len(raw)-len(strings.TrimRight(raw, mark)))%2 == 1
	if marked {
		raw = raw[:len(raw)-len(mark)]
	}
	j.open = marked && !last
	text := strings.TrimSpace(raw)
	// The words at the joint are one word, as the shell reads them, where no space parts them.
	if j.line.Len() > 0 && text != "" && (j.spaced || !strings.HasPrefix(raw, text)) {
		j.line.WriteByte(' ')
	}
	j.line.WriteString(text)
	j.spaced = !strings.HasSuffix(raw, text) || text == "" && (j.spaced || raw != "")
	return j.line.String(), j.first, !j.open
}

func stripQuotes(s string) string {
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// BaseName is the part of a path after its last slash or backslash. Evidence
// may use either separator, and the answer must not depend on the operating
// system that reads it, which filepath.Base would.
func BaseName(path string) string {
	path = strings.TrimRight(path, `/\`)
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

func looksLikeFile(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "$") {
		return false
	}
	return strings.Contains(s, ".") || strings.Contains(s, "/")
}

func shellWords(s string) []string {
	var words []string
	var buf strings.Builder
	inSingle := false
	inDouble := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && !inSingle:
			if i+1 < len(s) {
				buf.WriteByte(s[i+1])
				i++
			}
		case c == '\'' && !inDouble:
			inSingle = !inSingle
			buf.WriteByte(c)
		case c == '"' && !inSingle:
			inDouble = !inDouble
			buf.WriteByte(c)
		case !inSingle && !inDouble && (c == ' ' || c == '\t'):
			if buf.Len() > 0 {
				words = append(words, buf.String())
				buf.Reset()
			}
		default:
			buf.WriteByte(c)
		}
	}
	if buf.Len() > 0 {
		words = append(words, buf.String())
	}
	return words
}

func trimVarExpansion(s string) string {
	s = strings.ReplaceAll(s, "\"", "")
	s = strings.ReplaceAll(s, "'", "")
	if strings.HasPrefix(s, "$") {
		return ""
	}
	return s
}

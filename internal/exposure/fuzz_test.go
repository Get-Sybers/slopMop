package exposure

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/get-sybers/slopmop/internal/evidencetest"
)

// made is a value of the shape of a password that opens nothing: each number gives another.
func made(n int) string { return fmt.Sprintf("Spring%d!", 2000+n) }

// given writes a field and the value it is given.
func given(field, value string) string { return field + "=" + value }

// fixtures gives the text files of every fixture, whole and by their lines.
func fixtures(tb testing.TB) (texts, lines []string) {
	tb.Helper()
	names, err := filepath.Glob("../evidencetest/testdata/*/*")
	if err != nil || len(names) == 0 {
		tb.Fatalf("%d fixtures: %v", len(names), err)
	}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			tb.Fatal(err)
		}
		if !utf8.Valid(data) {
			continue
		}
		if len(data) < 8<<10 {
			texts = append(texts, string(data))
		}
		for line := range strings.Lines(string(data)) {
			if len(line) > 12 && len(line) < 300 {
				lines = append(lines, strings.TrimRight(line, "\r\n"))
			}
		}
	}
	return texts, lines
}

// isJSON reports whether a text is JSON documents and nothing else.
func isJSON(text string) bool {
	if first := strings.TrimLeft(text, " \t\r\n"); first == "" || (first[0] != '{' && first[0] != '[') {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	for {
		var doc any
		if err := dec.Decode(&doc); err != nil {
			return errors.Is(err, io.EOF)
		}
	}
}

// FuzzExtract: marking the lines of a text finds what reading every line
// finds, though it begins as JSON does, and each value is on a line of the text.
func FuzzExtract(f *testing.F) {
	table := load(f)
	texts, lines := fixtures(f)
	for _, text := range texts {
		f.Add(text)
	}
	for i := 0; i+3 < len(lines); i += 9 {
		f.Add(strings.Join(lines[i:i+3], "\n"))
	}
	f.Add(strings.Join(sampleLines()[:23], "\n"))
	f.Add("account\thost\nMSOL_0a1b\tAADC01\n\u0130\tb")
	// A text that is no JSON after all names its account behind its secret.
	f.Add("{\"password\":\"" + made(1) + "\"}\n\n\n\n{\"note\":\"user=mallory\"}\n{")
	f.Fuzz(func(t *testing.T, text string) {
		if !utf8.ValidString(text) || len(text) > 8<<10 {
			t.Skip()
		}
		got := table.Extract(text)
		if again := table.Extract(text); !slices.Equal(got, again) {
			t.Fatalf("read twice: %q and %q", brief(got), brief(again))
		}
		in := strings.Split(text, "\n")
		for _, it := range got {
			if it.Line < 1 || it.Line > len(in) || it.Value == "" || !utf8.ValidString(it.Value+it.Account+it.Service) {
				t.Errorf("%+v of a text of %d lines", it, len(in))
			}
		}
		if isJSON(text) {
			return
		}
		if want := table.ungrouped(table.byLine(text), in); !slices.Equal(got, want) {
			t.Errorf("Extract(%q) = %q, and line by line it is %q", text, brief(got), brief(want))
		}
	})
}

// FuzzLaterLine: what a line holds it holds wherever it stands. A text before
// it changes neither whose a secret is nor the line that is named.
func FuzzLaterLine(f *testing.F) {
	table := load(f)
	_, lines := fixtures(f)
	for i, line := range append(lines, sampleLines()...) {
		if i%6 == 0 {
			f.Add("user=mallory\n{", line)
		}
	}
	f.Add("[\"user=mallory\"]\n{\"a\":\n", given("secret", made(1)))
	f.Add("{\"a\":\"x user=mallory\"}\n\n\n\n\n\n\n\n\n\n{\"a\":\"y user=trudy\"}\n", given("secret", made(2)))
	f.Fuzz(func(t *testing.T, before, line string) {
		first := strings.TrimLeft(line, " \t\r\ufeff")
		if !utf8.ValidString(before+line) || len(before)+len(line) > 2<<10 || strings.ContainsAny(line, "\n$%`") || strings.HasPrefix(first, "{") || strings.HasPrefix(first, "[") {
			t.Skip()
		}
		// More lines stand between than an account is taken for a secret over.
		text := before + strings.Repeat("\n", near+2) + line
		at := strings.Count(text, "\n") + 1
		held, named := map[Item]bool{}, map[string]bool{}
		for _, it := range table.Extract(text) {
			held[it] = true
			named[it.Kind+it.Value] = true
		}
		for _, it := range table.Extract(line) {
			want := it
			want.Line = at
			// Whose a credential is said to be is listed once in a text.
			if !held[want] && (it.Kind != usernameKind || !named[it.Kind+it.Value]) {
				t.Errorf("%q holds %q, and not behind %q: %q", line, brief([]Item{it}), before, brief(table.Extract(text)))
			}
		}
	})
}

// FuzzDocument: a JSON document holds the same however it is laid out, and a
// value is on its own line where each has one.
func FuzzDocument(f *testing.F) {
	table := load(f)
	texts, lines := fixtures(f)
	for _, text := range texts {
		if json.Valid([]byte(text)) {
			f.Add(text)
		}
	}
	// A name that stands twice has two values, and both were given.
	double := func(members ...string) string {
		var b strings.Builder
		for i := 0; i+1 < len(members); i += 2 {
			fmt.Fprintf(&b, ",%q:%q", members[i], members[i+1])
		}
		return "{" + strings.TrimPrefix(b.String(), ",") + "}"
	}
	f.Add(double("user", "alice", "password", made(1), "password", made(2)))
	f.Add("[" + double("note", "user=eve") + "," + double("password", made(3)) + "]")
	f.Add(`{"a":{"user":null,"password":1e999},"username":["x"],"user":"\ud83d","token":"\u0000"}`)
	for i := 0; i+2 < len(lines); i += 30 {
		f.Add(double("cmd", lines[i], "output", lines[i+1], "user", "alice", "password", made(i)))
	}
	f.Fuzz(func(t *testing.T, text string) {
		if !utf8.ValidString(text) || len(text) > 4<<10 || !json.Valid([]byte(text)) {
			t.Skip()
		}
		var compact, wide bytes.Buffer
		if json.Compact(&compact, []byte(text)) != nil || json.Indent(&wide, []byte(text), "", " ") != nil {
			t.Fatal("a valid document is not laid out")
		}
		if c := compact.String(); c[0] != '{' && c[0] != '[' {
			t.Skip()
		}
		one, many := table.Extract(compact.String()), table.Extract(wide.String())
		in := strings.Split(wide.String(), "\n")
		plain := func(items []Item) []Item {
			out := slices.Clone(items)
			for i := range out {
				out[i].Line = 0
			}
			slices.SortFunc(out, func(a, b Item) int {
				return strings.Compare(a.Kind+a.Value+a.Account+a.Form+a.Service, b.Kind+b.Value+b.Account+b.Form+b.Service)
			})
			return slices.Compact(out)
		}
		if a, b := plain(one), plain(many); !slices.Equal(a, b) {
			t.Errorf("on one line %q holds %q, and on many %q", compact.String(), brief(a), brief(b))
		}
		for _, it := range many {
			// A value the document escapes, decodes or cleans is not on the line as it stands.
			if strings.ContainsAny(text, "\\$%`=") || it.Form == formHash || strings.HasPrefix(it.Value, "SHA256:") || strings.Contains(text, "ey") {
				continue
			}
			if !strings.Contains(in[it.Line-1], it.Value) && !strings.Contains(text, `"auth"`) {
				t.Errorf("%q is said to be on line %d, which is %q", it.Value, it.Line, in[it.Line-1])
			}
		}
	})
}

// A name that stands twice in an object has two values, and a string of many
// lines is read as its lines: an output kept in one string is not cut where a line is.
func TestExtractWholeDocuments(t *testing.T) {
	table := load(t)
	twice := fmt.Sprintf(`{"user":"alice","password":%q,"password":%q}`, made(1), made(2))
	if got, want := brief(table.Extract(twice)), []string{"username=alice", "password=" + made(1) + " of alice", "password=" + made(2) + " of alice"}; !slices.Equal(got, want) {
		t.Errorf("Extract(%q) = %q, want %q", twice, got, want)
	}
	output, err := json.Marshal(map[string]string{"output": strings.Repeat("nothing here\n", 2000) + "svc_sql:" + strings.Repeat("x\n", 9) + "user=alice " + given("password", made(3))})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := brief(table.Extract(string(output))), []string{"username=alice", "password=" + made(3) + " of alice"}; !slices.Equal(got, want) {
		t.Errorf("an output of 2,010 lines in one string holds %q, want %q", got, want)
	}
}

// The time a text takes grows with its length and no faster, whatever it
// repeats: one line of a crafted file does not hold a run.
func TestPace(t *testing.T) {
	table := load(t)
	const sid = "S-1-5-21-1111111111-2222222222-3333333333-"
	numbered := given("password", "Spring\x00!")
	for name, unit := range map[string]string{
		"pairs":              "user=a\x00 " + numbered + " ",
		"lines of pairs":     "user=a\x00 " + numbered + "\n",
		"keys with no value": "a:'",
		"open quotes":        "password=\"",
		"addresses":          "ssh a\x00@b\x00.corp.local ",
		"lines of secrets":   numbered + " ssh a\x00@h\x00.corp\n",
		"names that expand":  "A=" + strings.Repeat("x", 90) + "\nuser=${A}${A}${A}${A}\n",
		"a table":            "a\x00;b\n",
	} {
		t.Run(name, func(t *testing.T) {
			evidencetest.Paced(t, 32<<10, evidencetest.Repeated("user;password\n", unit, ""), func(text string) { table.Extract(text) })
		})
	}
	for name, unit := range map[string]string{
		"documents": "{\"user\":\"a\x00\",\"password\":\"b\x00-c!\"}\n",
		"brackets":  "{\"user\":\"a\x00\"}{\"x\":[[[[\"user=b\x00\"]]]]}",
	} {
		t.Run(name, func(t *testing.T) {
			evidencetest.Paced(t, 64<<10, evidencetest.Repeated("", unit, ""), func(text string) { table.Extract(text) })
		})
	}
	t.Run("identifiers of one line", func(t *testing.T) {
		evidencetest.Paced(t, 64<<10, evidencetest.Repeated("user=alice ", sid+"\x00 ", ""), func(text string) {
			table.Identified(text)
			table.Extract(text)
		})
	})
	t.Run("accounts of one line", func(t *testing.T) {
		evidencetest.Paced(t, 32<<10, evidencetest.Repeated("", "CORP\\a\x00 ", ""), func(text string) {
			line := NewLine(text)
			for account := range strings.SplitSeq(text, " ") {
				table.Collected(usernameKind, strings.TrimPrefix(account, "CORP\\"), nil, line)
			}
		})
	})
}

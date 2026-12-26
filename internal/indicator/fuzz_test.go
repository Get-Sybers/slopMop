package indicator

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzExtract: the search by places and by pieces finds what each expression
// finds in one pass over the text, and each value stands where it is said to.
func FuzzExtract(f *testing.F) {
	table, err := LoadPatterns()
	if err != nil {
		f.Fatal(err)
	}
	before := asWritten(f)
	for _, seed := range []string{
		"GET https://Graph.Microsoft.com/v1.0/users from 10.20.30.40/24, 0.0.0.0 and v1.2.3.4-rc1", "OPS@Corp.Example.COM \u212aube.example.com \u017fmb://a.b/c",
		"curl -A Evil/1.0 http://a.example/x; curl -A Good/2.0 http://b.example/y", "powershell -enc\nSQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQ==",
		"a.a.a.com.com-a.com\u00e9.com..com", "User-Agent: sqlmap/1.10.12 \"userAgent\" : \"Mozilla/5.0\"", "CVE-2026-12345 6F9619FF-8B86-D011-B42D-00C04FC964FF",
		"AKIA" + strings.Repeat("Q", 16), strings.Repeat("eyJhbGciOiJub25l.", 3), strings.Repeat("0a", 16) + " " + strings.Repeat("0B", 20),
	} {
		f.Add(seed)
	}
	names, err := filepath.Glob("../evidencetest/testdata/*/*.txt")
	if err != nil {
		f.Fatal(err)
	}
	for _, name := range names {
		if data, err := os.ReadFile(name); err == nil && utf8.Valid(data) {
			f.Add(string(data))
		}
	}
	f.Fuzz(func(t *testing.T, text string) {
		if !utf8.ValidString(text) || len(text) > 4<<10 {
			t.Skip()
		}
		byPlace := func(a, b Match) int {
			if a.Start != b.Start {
				return a.Start - b.Start
			}
			return strings.Compare(a.Value+a.Type, b.Value+b.Type)
		}
		got := table.Extract(text)
		sorted, want := slices.SortedFunc(slices.Values(got), byPlace), slices.SortedFunc(slices.Values(table.onePass(before, text)), byPlace)
		if !slices.Equal(sorted, want) {
			t.Errorf("Extract(%q) = %+v, and one pass gives %+v", text, sorted, want)
		}
		last := 0
		for _, m := range got {
			if m.Start < last || !strings.Contains(text[m.Start:], m.Value) {
				t.Errorf("%+v is out of order, or stands elsewhere in %q", m, text)
			}
			last = m.Start
		}
	})
}

// FuzzAgents: each user agent of a line is found, however many commands of
// the line give one.
func FuzzAgents(f *testing.F) {
	table, err := LoadPatterns()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(uint8(0), uint8(1), "http://a.example/x", " ; ")
	f.Add(uint8(2), uint8(3), "-s http://a.example/x | sh", " && ")
	f.Fuzz(func(t *testing.T, first, second uint8, rest, between string) {
		forms := []string{"curl -A ", "curl -s -A '", "wget --user-agent=", "curl -H \"User-Agent: ", "{\"userAgent\": \""}
		if len(rest)+len(between) > 200 || !utf8.ValidString(rest+between) || strings.Contains(rest+between, "\n") {
			t.Skip()
		}
		line := forms[int(first)%len(forms)] + "Evil/1.0\" " + rest + between + " " + forms[int(second)%len(forms)] + "Good/2.0\" " + rest
		var found []string
		for _, m := range table.Extract(line) {
			found = append(found, m.Value)
		}
		for _, agent := range []string{"Evil/1.0", "Good/2.0"} {
			if !slices.Contains(found, agent) {
				t.Errorf("%q names %s, and %q are found", line, agent, found)
			}
		}
	})
}

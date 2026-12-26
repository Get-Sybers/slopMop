package structured

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func loadFormats(t *testing.T) Table {
	t.Helper()
	table, err := LoadFormats()
	if err != nil {
		t.Fatal(err)
	}
	return table
}

func TestClassify(t *testing.T) {
	table := loadFormats(t)
	cases := []struct {
		name string
		want Format
		ok   bool
	}{
		{"report.json", JSON, true},
		{"events.JSONL", JSON, true},
		{"scan.xml", XML, true},
		{"summary.html", HTML, true},
		{"summary.HTM", HTML, true},
		{"notes.txt", "", false},
		{"json", "", false},
	}
	for _, c := range cases {
		got, ok := table.Classify(c.name)
		if got != c.want || ok != c.ok {
			t.Errorf("Classify(%q) = %q, %v; want %q, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestExtract(t *testing.T) {
	table := loadFormats(t)
	cases := []struct {
		name     string
		format   Format
		text     string
		values   []string
		commands []string
	}{
		{
			name:   "json escapes are decoded",
			format: JSON,
			text:   `{"url": "http:\/\/198.51.100.7\/a", "path": "C:\\loot\\out.txt", "n": 3, "ok": true}`,
			values: []string{"n", "ok", "path", `C:\loot\out.txt`, "url", "http://198.51.100.7/a"},
		},
		{
			name:     "json command fields at any depth",
			format:   JSON,
			text:     `{"steps": [{"Command_Line": "nmap -sV 10.0.0.5"}, {"cmd": " whoami "}, {"note": "id"}]}`,
			values:   []string{"steps", "Command_Line", "nmap -sV 10.0.0.5", "cmd", "whoami", "note", "id"},
			commands: []string{"nmap -sV 10.0.0.5", "whoami"},
		},
		{
			name:     "json argument vector is one command",
			format:   JSON,
			text:     `{"argv": ["curl", "-s", "http://a.example/x"]}`,
			values:   []string{"argv", "curl", "-s", "http://a.example/x"},
			commands: []string{"curl -s http://a.example/x"},
		},
		{
			name:     "json list of command lines",
			format:   JSON,
			text:     `{"commands": ["id", "net user /domain", 7]}`,
			values:   []string{"commands", "id", "net user /domain"},
			commands: []string{"id", "net user /domain"},
		},
		{
			name:     "json lines",
			format:   JSON,
			text:     "{\"cmd\": \"id\"}\n{\"cmd\": \"hostname\"}\n",
			values:   []string{"cmd", "id", "cmd", "hostname"},
			commands: []string{"id", "hostname"},
		},
		{
			name:   "json keys are values",
			format: JSON,
			text:   `{"10.0.0.9": {"open": [445]}}`,
			values: []string{"10.0.0.9", "open"},
		},
		{
			name:     "xml text, attributes, entities and cdata",
			format:   XML,
			text:     `<?xml version="1.0" encoding="UTF-16"?><run host="10.0.0.5"><!-- by agent --><command>curl "http://a.example/x?a=1&amp;b=2"</command><out><![CDATA[uid=0 <root>]]></out><step cmdline="whoami /all"/></run>`,
			values:   []string{"10.0.0.5", "by agent", `curl "http://a.example/x?a=1&b=2"`, "uid=0 <root>", "whoami /all"},
			commands: []string{`curl "http://a.example/x?a=1&b=2"`, "whoami /all"},
		},
		{
			name:     "html text, attributes, comments and code",
			format:   HTML,
			text:     `<!DOCTYPE html><html><head><style>a { margin: 0 }</style><script>var c2 = "198.51.100.7";</script></head><body><h1>Run &amp; report</h1><!-- cve-2024-1234 --><a href="https://a.example/x?a=1&amp;b=2" title='a > b'>link</a><p>1 < 2<br/>done</p><code>nmap <b>-sV</b> 10.0.0.5</code></body></html>`,
			values:   []string{`var c2 = "198.51.100.7";`, "Run & report", "cve-2024-1234", "https://a.example/x?a=1&b=2", "a > b", "link", "1 < 2", "done", "nmap", "-sV", "10.0.0.5"},
			commands: []string{"nmap -sV 10.0.0.5"},
		},
		{
			name:     "html left unclosed",
			format:   HTML,
			text:     `<p>x<kbd>id<a href="http://a.example`,
			values:   []string{"x", "id", "http://a.example"},
			commands: []string{"id"},
		},
		{name: "empty json", format: JSON},
		{name: "empty xml", format: XML},
		{name: "empty html", format: HTML},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := table.Extract(c.format, c.text)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Values, c.values) {
				t.Errorf("values = %q, want %q", got.Values, c.values)
			}
			if !slices.Equal(got.Commands, c.commands) {
				t.Errorf("commands = %q, want %q", got.Commands, c.commands)
			}
		})
	}
}

func TestExtractRejects(t *testing.T) {
	table := loadFormats(t)
	cases := []struct {
		name   string
		format Format
		text   string
	}{
		{"truncated json", JSON, `{"cmd": "id"`},
		{"not json", JSON, "scan complete\n"},
		{"second document broken", JSON, "{}\n{]"},
		{"truncated xml", XML, `<run><command>id`},
		{"unknown format", Format("yaml"), "a: b"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := table.Extract(c.format, c.text)
			if err == nil {
				t.Fatalf("no error; report = %+v", got)
			}
			if len(got.Values)+len(got.Commands) > 0 {
				t.Errorf("a rejected text yields %+v", got)
			}
		})
	}
}

func TestDecodeFormatsRejects(t *testing.T) {
	const formats = `"formats": [{"name": "json", "extensions": [".json"]}, {"name": "xml", "extensions": [".xml"]}, {"name": "html", "extensions": [".html"]}]`
	cases := []struct {
		name string
		data string
		want string
	}{
		{"unknown field", `{"extra": 1}`, "unknown field"},
		{"trailing data", `{` + formats + `, "command_fields": ["cmd"]} {}`, "data after the document"},
		{"missing format", `{"formats": [], "command_fields": ["cmd"]}`, "0 formats, want 3"},
		{"wrong order", `{"formats": [{"name": "xml", "extensions": [".xml"]}, {"name": "json", "extensions": [".json"]}, {"name": "html", "extensions": [".html"]}], "command_fields": ["cmd"]}`, `format 1 is "xml"`},
		{"no extensions", `{"formats": [{"name": "json"}, {"name": "xml", "extensions": [".xml"]}, {"name": "html", "extensions": [".html"]}], "command_fields": ["cmd"]}`, "has no extensions"},
		{"upper-case extension", `{"formats": [{"name": "json", "extensions": [".JSON"]}, {"name": "xml", "extensions": [".xml"]}, {"name": "html", "extensions": [".html"]}], "command_fields": ["cmd"]}`, "not a lower-case dot extension"},
		{"shared extension", `{"formats": [{"name": "json", "extensions": [".x"]}, {"name": "xml", "extensions": [".x"]}, {"name": "html", "extensions": [".html"]}], "command_fields": ["cmd"]}`, `extension ".x" is in`},
		{"no command fields", `{` + formats + `}`, "no command fields"},
		{"field not normalised", `{` + formats + `, "command_fields": ["command_line"]}`, "not lower-case letters and digits"},
		{"field twice", `{` + formats + `, "command_fields": ["cmd", "cmd"]}`, "listed twice"},
		{"element in two lists", `{` + formats + `, "command_fields": ["cmd"], "command_elements": ["code"], "dropped_elements": ["code"]}`, `element "code" is a`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := decodeFormats([]byte(c.data))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want one holding %q", err, c.want)
			}
		})
	}
}

// FuzzExtractHTML checks that the hand-written scanner ends on any input.
func FuzzExtractHTML(f *testing.F) {
	table, err := LoadFormats()
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{"<a href='x'>y</a>", "<", "<<a =>", "<style>", "<!--", "<code a=\"", "</ >"} {
		f.Add(seed)
	}
	f.Fuzz(func(_ *testing.T, text string) {
		table.extractHTML(text)
	})
}

// addresses are the words of a text that hold an address: what an
// investigator looks for in a report, wherever in it they stand.
func addresses(text string) []string {
	return regexp.MustCompile(`[A-Za-z0-9.-]{3,}@[A-Za-z0-9.-]{3,}|[a-z]{3,}://[A-Za-z0-9./-]{3,}`).FindAllString(text, -1)
}

// FuzzExtractJSON: each text of a JSON report, a name or a value, is among its
// values as often as it stands there, and each text of a command field is a command.
func FuzzExtractJSON(f *testing.F) {
	table, err := LoadFormats()
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{
		`{"cmd":"curl http://198.51.100.7/a","cmd":"id"}`, `{"a":{"b":[1,null,true,"x"],"b":"y"},"a":"z"}`, "{\"CommandLine\":\"id\"}\n{\"argv\":[\"a\",\"b c\"]}\n",
		`["\ud800","\u0000","\u000a"]`, `[[[[[["a"]]]]]]`, `{"":""}`, `1e999 "a"`, `{"a":"b"`, `{"a" "b"}`, `[1,]`, `"\ufeff"`,
	} {
		f.Add(seed)
	}
	names, err := filepath.Glob("../evidencetest/testdata/*/*.json*")
	if err != nil {
		f.Fatal(err)
	}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(data))
	}
	f.Fuzz(func(t *testing.T, text string) {
		r, err := table.Extract(JSON, text)
		var want []string
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		for {
			token, bad := dec.Token()
			if bad != nil {
				// The two agree on what is no JSON, but for a text that ends inside a document.
				if err == nil && !errors.Is(bad, io.EOF) {
					t.Fatalf("read as JSON, which it is not: %v", bad)
				}
				break
			}
			if s, is := token.(string); is && strings.TrimSpace(s) != "" {
				want = append(want, strings.TrimSpace(s))
			}
		}
		if err != nil {
			if len(r.Values)+len(r.Commands) > 0 {
				t.Errorf("values beside the error %v", err)
			}
			return
		}
		got := slices.Sorted(slices.Values(r.Values))
		if slices.Sort(want); !slices.Equal(got, want) {
			t.Errorf("values = %q, want %q", got, want)
		}
		for _, c := range r.Commands {
			for _, word := range strings.Fields(c) {
				if !slices.ContainsFunc(r.Values, func(v string) bool { return strings.Contains(v, word) }) {
					t.Errorf("the command %q holds %q, which is no value", c, word)
				}
			}
		}
	})
}

// FuzzExtractMarkup: no address an XML or an HTML report holds is lost,
// whether it stands in text, a value, a comment, a tag or a document type.
func FuzzExtractMarkup(f *testing.F) {
	table, err := LoadFormats()
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{
		`<!DOCTYPE a [<!ENTITY x SYSTEM "http://198.51.100.7/evil.dtd">]><a b="c">&x;<!-- d --></a>`, `<?pi http://198.51.100.7/a?><a><![CDATA[bob@corp.example]]></a>`,
		`<p>From <bob@corp.example> at <http://198.51.100.7/x.sh> or <a href='ftp://198.51.100.7/y'>z</a>`, `<p http://198.51.100.7/x>`, `<code>curl http://198.51.100.7/a</code>`, `</http://198.51.100.7>`,
	} {
		f.Add(seed, true)
		f.Add(seed, false)
	}
	f.Fuzz(func(t *testing.T, text string, isXML bool) {
		format := HTML
		if isXML {
			format = XML
		}
		r, err := table.Extract(format, text)
		// A text with none of them splits no address and spells none another way; a page drops its styles.
		if err != nil || strings.ContainsAny(text, "&\r") || !utf8.ValidString(text) || strings.Contains(strings.ToLower(text), "style") || strings.Contains(strings.ToLower(text), "!doctype") && !isXML {
			return
		}
		values := strings.Join(r.Values, "\n")
		for _, address := range addresses(text) {
			// A sign that opens or ends a tag ends the address with it.
			if !strings.Contains(values, address) {
				t.Errorf("%s: %q is among no value: %q", format, address, r.Values)
			}
		}
	})
}

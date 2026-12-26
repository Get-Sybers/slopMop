package injection

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzRead: whatever a request holds, what is read of its code is bounded, is
// text on one line and is the same when it is read again.
func FuzzRead(f *testing.F) {
	table, err := Load()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(open+guard+"Shell("+lit("ver")+")"+tail+page, false)
	f.Add(open+guard+"Dim a=Chr(47)&"+lit("c whoami")+sep+"Process.Start("+lit("cmd.exe")+",a):a&=a"+tail+page, true)
	f.Add(open+"p.StartInfo.Arguments="+lit("x")+":p.StartInfo.FileName=Request.Headers("+lit("X-Cmd")+")", false)
	f.Add(open+guard+strings.Repeat("a&=(a&Chr(&H41)):", 40)+"Shell(a)", false)
	names, err := filepath.Glob("../evidencetest/testdata/nemesiis/*")
	if err != nil {
		f.Fatal(err)
	}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if utf8.ValidString(line) && table.Carries(line) {
				f.Add(line, true)
			}
		}
	}
	f.Fuzz(func(t *testing.T, text string, plus bool) {
		if !utf8.ValidString(text) || len(text) > 8<<10 {
			t.Skip()
		}
		code, ok := table.Read(text, plus)
		if again, is := table.Read(text, plus); is != ok || !reflect.DeepEqual(code, again) {
			t.Fatalf("read twice: %+v and %+v", code, again)
		}
		if ok && !table.Carries(text) {
			t.Error("code is read from a text that is said to carry none")
		}
		if len(code.Text) > maxCode || len(code.Commands) > maxCommands || len(code.Fed) > maxCommands || len(code.Takes) > maxTakes {
			t.Errorf("%d bytes, %d commands, %d sources and %d fields", len(code.Text), len(code.Commands), len(code.Fed), len(code.Takes))
		}
		for _, command := range code.Commands {
			if len(command) > maxCommand || !utf8.ValidString(command) {
				t.Errorf("a command of %d bytes, or one cut inside a character: %q", len(command), command)
			}
		}
		if !utf8.ValidString(code.Text) || strings.ContainsAny(code.Text, "\n\r\u2028\u2029") {
			t.Errorf("the code is not one line: %q", code.Text)
		}
	})
}

// FuzzStarted: the program a code starts, with its arguments, is read in each
// way code writes it, and no statement before it hides it.
func FuzzStarted(f *testing.F) {
	table, err := Load()
	if err != nil {
		f.Fatal(err)
	}
	for form := range 8 {
		f.Add("", "cmd.exe", `/c whoami > "C:\a b\o.txt"`, form)
		f.Add(`Dim x="a":r.Write((1))`, `C:\Windows\x.exe`, "-a", form)
	}
	f.Add(`"`, "a", "b", 0)
	f.Add("(", "a", "b", 3)
	f.Fuzz(func(t *testing.T, before, program, arguments string, form int) {
		// What a readable code writes another way is not looked for as it stands.
		odd := func(text string) bool {
			return strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r >= 0x7f || r == '%' || r == '&' }) || strings.TrimSpace(text) != text || strings.Contains(text, "  ") || text == ""
		}
		if odd(program) || odd(arguments) || len(before)+len(program)+len(arguments) > 200 || !utf8.ValidString(before) || strings.ContainsAny(before, "\n\r\u2028\u2029%&") {
			t.Skip()
		}
		literal := func(text string) string { return `"` + strings.ReplaceAll(text, `"`, `""`) + `"` }
		pieces := func(text string) string {
			var all []string
			for i, c := range []byte(text) {
				if i%3 == 0 {
					all = append(all, "Chr("+strconv.Itoa(int(c))+")")
				} else {
					all = append(all, literal(string(c)))
				}
			}
			return strings.Join(all, "&")
		}
		p, a := literal(program), literal(arguments)
		forms := []string{
			"Process.Start(" + p + "," + a + ")",
			"System.Diagnostics.Process.Start( ((" + p + ")) , (" + a + ") )",
			"Dim q=" + p + ":Dim s As String=" + a + ":Process.Start(q,s)",
			"Dim i As New ProcessStartInfo():i.FileName=" + p + ":i.Arguments=" + a,
			"i.Arguments=" + a + sep + "i.FileName=" + p,
			"Shell(" + p + "&\" \"+" + a + ")",
			"CreateObject(\"WScript.Shell\").Run(" + p + "&\" \"&" + a + ")",
			"Dim q=" + literal(program[:1]) + ":q&=" + literal(program[1:]) + ":Process.Start(q," + pieces(arguments) + ")",
		}
		if form < 0 || form >= len(forms) {
			t.Skip()
		}
		code, ok := table.Read(open+guard+before+sep+forms[form]+tail+page, false)
		// The code is compiled with a backslash for each slash it holds; one written by its number stays.
		slashes := strings.NewReplacer("/", `\`)
		want := slashes.Replace(program + " " + arguments)
		if !ok || !slices.ContainsFunc(code.Commands, func(c string) bool { return strings.Contains(slashes.Replace(c), want) }) {
			t.Errorf("%q behind %q starts %q, and %q is read, fed by %q", forms[form], before, want, code.Commands, code.Fed)
		}
	})
}

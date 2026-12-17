package injection

import (
	"slices"
	"strings"
	"testing"
)

// The parts of a path that injects code, as a server decodes it: a curly
// quotation mark and a line separator. No path here works as a request.
const (
	sep   = "\u2028"
	quote = "\u201d"
	open  = "/:" + quote + ",1)" + sep
	tail  = sep + "End Sub" + sep + "Sub R(__ctrl)" + sep + "#Const P=1" + sep + "#EndIf"
	page  = "/.../.../Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.1.2_none_0a1b/default.aspx"
)

func lit(s string) string { return "\u201c" + s + quote }

// A path injects code where it holds a line break and the opening of a form
// or its code; the code is read readable, with the commands it starts, the
// fields of the request it reads and the page it is compiled as.
func TestRead(t *testing.T) {
	table, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, text string
		plus, ok   bool
		want       Code
	}{
		{name: "a path of a site", text: "/Content/site.css"},
		{name: "a line break alone", text: "/a" + sep + "b"},
		{name: "a constructor with no line break", text: "/a Shared Sub New() x End Sub"},
		{
			name: "a program and its arguments, set apart", ok: true,
			text: open + "Shared Sub New()" + sep + "Dim p As New Process()" + sep + "p.StartInfo.FileName=" + lit("cmd.exe") + sep +
				"p.StartInfo.Arguments=" + lit(`/c whoami > C:\Windows\TEMP\o_k3x9qa.txt 2>&1`) + sep + "p.Start()" + tail + page,
			want: Code{
				Form:     "NemesIIS",
				Text:     `Dim p As New Process(); p.StartInfo.FileName="cmd.exe"; p.StartInfo.Arguments="/c whoami > C:\Windows\TEMP\o_k3x9qa.txt 2>&1"; p.Start()`,
				Commands: []string{`cmd.exe /c whoami > C:\Windows\TEMP\o_k3x9qa.txt 2>&1`},
				Page:     "Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.1.2_none_0a1b/default.aspx",
			},
		},
		{
			name: "a space written as +, as a W3C log writes it", ok: true, plus: true,
			text: strings.ReplaceAll(open+"Shared Sub New()"+sep+"Process.Start("+lit("cmd.exe")+","+lit("/c net user")+")"+tail+page, " ", "+"),
			want: Code{
				Form: "NemesIIS", Text: `Process.Start("cmd.exe","/c net user")`, Commands: []string{"cmd.exe /c net user"},
				Page: "Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.1.2_none_0a1b/default.aspx",
			},
		},
		{
			name: "percent-escapes, as a log keeps a line break", ok: true,
			text: "/:%E2%80%9D,1)%e2%80%a8Shared Sub New%E2%80%A8Shell(%22cmd /c ver%22)%E2%80%A8End Sub",
			want: Code{Form: "NemesIIS", Text: `Shell("cmd /c ver")`, Commands: []string{"cmd /c ver"}},
		},
		{
			name: "the entities of a preservation file", ok: true,
			text: `/:&#x201d;,1)&#x2028;Shared Sub New()&#x2028;CreateObject(&quot;WScript.Shell&quot;).Run(&quot;cmd /c ver&quot;)&#x2028;End Sub`,
			want: Code{Form: "NemesIIS", Text: `CreateObject("WScript.Shell").Run("cmd /c ver")`, Commands: []string{"cmd /c ver"}},
		},
		{
			name: "a command taken from a header of the request", ok: true,
			text: open + "Shared Sub New" + sep + "Process.Start(" + lit("cmd.exe") + "," + lit("/c ") + "&Request.Headers(" + lit("X-Cmd") + "))" + tail,
			want: Code{
				Form: "NemesIIS", Text: `Process.Start("cmd.exe","/c "&Request.Headers("X-Cmd"))`,
				Commands: []string{"cmd.exe /c"}, Takes: []string{`Request.Headers("X-Cmd")`},
			},
		},
		{
			name: "two programs, and a quotation mark written twice", ok: true,
			text: open + "Shared Sub New()" + sep + "Process.Start(" + lit("whoami.exe") + ")" + sep +
				"Dim i As New ProcessStartInfo(" + lit("cmd.exe") + "," + lit(`/c dir ""C:\Program Files""`) + ")" + tail,
			want: Code{
				Form: "NemesIIS", Text: `Process.Start("whoami.exe"); Dim i As New ProcessStartInfo("cmd.exe","/c dir ""C:\Program Files""")`,
				Commands: []string{"whoami.exe", `cmd.exe /c dir "C:\Program Files"`},
			},
		},
		{
			name: "code that starts nothing", ok: true,
			text: open + "Shared Sub New()" + sep + "Dim r=HttpContext.Current.Response" + sep + "r.End()" + tail,
			want: Code{Form: "NemesIIS", Text: "Dim r=HttpContext.Current.Response; r.End()"},
		},
		{
			name: "an opening whose code is not read", ok: true,
			text: open + "#If P=0" + page,
			want: Code{Form: "NemesIIS", Page: "Windows/WinSxS/amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.1.2_none_0a1b/default.aspx"},
		},
		{
			name: "a constructor after a line break, with no opening", ok: true,
			text: "/(X(A))/a" + sep + "Shared Sub New()" + sep + "Shell(" + lit("ver") + ")" + sep + "End Sub",
			want: Code{Form: "NemesIIS", Text: `Shell("ver")`, Commands: []string{"ver"}},
		},
	} {
		got, ok := table.Read(tt.text, tt.plus)
		if ok != tt.ok || got.Form != tt.want.Form || got.Text != tt.want.Text || got.Page != tt.want.Page ||
			!slices.Equal(got.Commands, tt.want.Commands) || !slices.Equal(got.Takes, tt.want.Takes) {
			t.Errorf("%s: Read(%q) = %+v, %v; want %+v, %v", tt.name, tt.text, got, ok, tt.want, tt.ok)
		}
		if tt.ok && !table.Carries(tt.text) {
			t.Errorf("%s: Carries(%q) is false of a text that injects code", tt.name, tt.text)
		}
	}
}

// What one text gives is bounded, and a table with nothing in it reads nothing.
func TestReadIsBounded(t *testing.T) {
	table, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var many strings.Builder
	for range maxCommands + 8 {
		many.WriteString("Shell(" + lit("ver") + ")" + sep)
	}
	got, ok := table.Read(open+"Shared Sub New()"+sep+many.String()+"End Sub", false)
	if !ok || len(got.Commands) != maxCommands {
		t.Errorf("code that starts %d commands gives %d, want %d", maxCommands+8, len(got.Commands), maxCommands)
	}
	long := open + "Shared Sub New()" + sep + "Shell(" + lit(strings.Repeat("a", 2*maxCode)) + ")" + sep + "End Sub"
	if got, ok = table.Read(long, false); !ok || len(got.Text) != maxCode || len(got.Commands) != 1 || len(got.Commands[0]) != maxCommand {
		t.Errorf("long code is kept as %d bytes with a command of %d, want %d and %d", len(got.Text), len(got.Commands[0]), maxCode, maxCommand)
	}
	if _, ok = table.Read(strings.Repeat("a", MaxText)+long, false); ok {
		t.Error("code past the first MaxText bytes of a text is read")
	}
	if _, ok = (Table{}).Read(long, false); ok || (Table{}).Carries(long) || (Table{}).Marks() != nil {
		t.Error("a table with nothing in it reads code")
	}
	if got := table.Marks(); !slices.Equal(got, []string{")" + sep, ")\u2029"}) {
		t.Errorf("Marks() = %q", got)
	}
}

func TestDecodeRejects(t *testing.T) {
	const (
		breaks = `"breaks": {"to": "; ", "from": ["\u2028"]}`
		form   = `{"name": "A", "opens": "/:", "code": "a(?P<code>.*)b", "page": "(?P<page>p)", "marks": [")\u2028"]}`
		rest   = `"starts": ["(?P<program>x)"], "takes": "(?P<from>f)(?P<name>n)"`
		ok     = `{` + breaks + `, "readable": [], "forms": [` + form + `], ` + rest + `}`
	)
	if _, err := decode([]byte(ok)); err != nil {
		t.Fatalf("a table with one form: %v", err)
	}
	with := func(old, to string) string { return strings.Replace(ok, old, to, 1) }
	for name, tt := range map[string][2]string{
		"not json":              {`{`, "injections.json"},
		"an unknown key":        {with(`"readable"`, `"more": 1, "readable"`), "unknown field"},
		"trailing data":         {ok + `{}`, "trailing data"},
		"no line break":         {with(`["\u2028"]`, `[]`), "breaks"},
		"a rewrite to nothing":  {with(`"readable": []`, `"readable": [{"to": "", "from": ["a"]}]`), "readable[0]"},
		"a way given twice":     {with(`"readable": []`, `"readable": [{"to": "b", "from": ["a", "a"]}]`), "given twice"},
		"no forms":              {with(form, ``), "no forms"},
		"an empty name":         {with(`"name": "A"`, `"name": ""`), "empty or used twice"},
		"a name used twice":     {with(form, form+`,`+form), "empty or used twice"},
		"an opening with group": {with(`"opens": "/:"`, `"opens": "(/:)"`), "opens needs"},
		"code with no group":    {with(`a(?P<code>.*)b`, `ab`), "code needs"},
		"a page with two":       {with(`(?P<page>p)`, `(?P<page>p)(q)`), "page needs"},
		"no marks":              {with(`[")\u2028"]`, `[]`), "no marks"},
		"a mark of one":         {with(`[")\u2028"]`, `[")"]`), "fewer than two"},
		"no starts":             {with(`["(?P<program>x)"]`, `[]`), "no starts"},
		"a start with no group": {with(`(?P<program>x)`, `x`), "starts[0]"},
		"a start of another":    {with(`(?P<program>x)`, `(?P<tool>x)`), "starts[0]"},
		"a bad start":           {with(`(?P<program>x)`, `(`), "starts[0]"},
		"takes with one group":  {with(`(?P<from>f)(?P<name>n)`, `(?P<from>f)`), "takes"},
	} {
		if _, err := decode([]byte(tt[0])); err == nil || !strings.Contains(err.Error(), tt[1]) {
			t.Errorf("%s: error = %v, want one containing %q", name, err, tt[1])
		}
	}
}

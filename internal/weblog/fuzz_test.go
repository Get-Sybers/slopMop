package weblog

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// FuzzRead: a text is a log to IsLog where it is one to Read; its requests
// stand in the order of its lines; and written out, each stands alone on the
// line it has in the text, so what one holds never reads as another.
func FuzzRead(f *testing.F) {
	for _, seed := range []string{
		w3cLog, combinedLog, errorLog, namedErrorLog, "#Fields: cs-method cs-method\nGET POST\n", "a - - [08/Sep/2026:05:12:44 +0200] \"\\", "#a:\n#Fields: cs-uri s-reason\n?a?b URL\n#Da",
		"#Fields: c-ip cs-method cs-uri-stem\n\u2003a \u0085 `\n",
	} {
		f.Add(seed)
	}
	names, err := filepath.Glob("../evidencetest/testdata/*/*.log")
	if err != nil {
		f.Fatal(err)
	}
	for _, name := range names {
		if data, err := os.ReadFile(name); err == nil && len(data) < 32<<10 {
			f.Add(string(data))
		}
	}
	f.Fuzz(func(t *testing.T, text string) {
		log, ok := Read(text)
		if is := IsLog(text); is != ok {
			t.Fatalf("IsLog = %t and Read = %t", is, ok)
		}
		if again, _ := Read(text); !reflect.DeepEqual(log, again) {
			t.Fatal("read twice, and not alike")
		}
		if !ok {
			return
		}
		written := strings.SplitAfter(log.Text(), "\n")
		if len(written) != log.Lines+1 || written[log.Lines] != "" {
			t.Fatalf("a log of %d lines is written as %d", log.Lines, len(written)-1)
		}
		if whole := log.TextOf(func(Request) bool { return true }); whole != log.Text() {
			t.Error("the text of every request is not the text of the log")
		}
		last := 0
		for _, r := range log.Requests {
			if r.Line <= last || r.Line > log.Lines {
				t.Fatalf("a request on line %d follows one on line %d of %d", r.Line, last, log.Lines)
			}
			last = r.Line
			if written[r.Line-1] != r.String()+"\n" {
				t.Errorf("line %d is written as %q, and its request is %q", r.Line, written[r.Line-1], r)
			}
			// Five fields stand before the target, so no client passes for a status, and no line runs on into the next.
			fields := strings.SplitN(r.String(), " ", 5)
			if len(fields) != 5 || slices.ContainsFunc(fields[:4], func(field string) bool { return strings.ContainsFunc(field, unicode.IsSpace) }) {
				t.Errorf("%q does not have its time, client, method and status before the target", r)
			}
			if strings.HasSuffix(r.String(), `\`) || strings.HasSuffix(r.String(), "`") {
				t.Errorf("%q continues on the next line", r)
			}
			written[r.Line-1] = "\n"
			for _, value := range []string{r.Client, r.User, r.Method, r.Path, r.Query, r.Agent, r.Referer, r.Reason} {
				if strings.ContainsFunc(value, breaks) || !utf8.ValidString(value) {
					t.Errorf("%q can break a line, or is no text", value)
				}
			}
			if len(r.Variables()) > maxVariables {
				t.Errorf("%d variables", len(r.Variables()))
			}
		}
		if left := strings.Join(written, ""); strings.Trim(left, "\n") != "" {
			t.Errorf("lines that hold no request are not empty: %q", left)
		}
	})
}

// asHTTPD and asNGINX write a field of the access log as each server does.
func asHTTPD(field string) string {
	var b strings.Builder
	for _, c := range []byte(field) {
		switch i := strings.IndexByte("\b\n\r\t\v\"\\", c); {
		case i >= 0:
			b.WriteString([]string{`\b`, `\n`, `\r`, `\t`, `\v`, `\"`, `\\`}[i])
		case c < ' ' || c >= 0x7f:
			fmt.Fprintf(&b, `\x%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func asNGINX(field string) string {
	var b strings.Builder
	for _, c := range []byte(field) {
		if c < ' ' || c >= 0x7f || c == '"' || c == '\\' {
			fmt.Fprintf(&b, `\x%02X`, c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// FuzzLogged: whatever a client sends, of any length a server takes, its
// request is read as the server logged it, and so are those around it. One
// request that made the log unreadable would hide every other.
func FuzzLogged(f *testing.F) {
	for _, nginx := range []bool{true, false} {
		f.Add("", "/a?b=c", "https://www.example.com/", "Example/1.0", 1, nginx)
		f.Add("x [01/Jan/2020:00:00:00 +0000]", "/admin", "", "sqlmap/1.10.12#stable", 1, nginx)
		f.Add(`x [01/Jan/2020:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"`, "/admin", "", "a", 1, nginx)
		f.Add("[", "/%ff%00", "\" \"", "\\\"\n", 1, nginx)
		f.Add("\xff", "/\xff", "\xff", "\xff", 8000, nginx)
	}
	f.Fuzz(func(t *testing.T, user, target, referer, agent string, times int, nginx bool) {
		// A server takes 8 KiB of a line and of each header, and the user from one of them in Base64.
		long := func(field string, most int) string {
			if times < 1 || times > 1<<13 || field == "" {
				return field
			}
			whole := strings.Repeat(field, min(times, most/len(field)+1))
			return whole[:min(len(whole), most)]
		}
		user, target, referer, agent = long(user, 6000), long("/"+target, 8000), long(referer, 8190), long(agent, 8190)
		write, format := asHTTPD, "%s - %s [%s] \"GET %s HTTP/1.1\" 200 5 \"%s\" \"%s\"\n"
		if nginx {
			write = asNGINX
		}
		given := func(field string) string {
			if field == "" {
				return "-"
			}
			return write(field)
		}
		at := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		line := func(n int, user, target, referer, agent string) string {
			return fmt.Sprintf(format, "203.0.113.7", given(user), at.Add(time.Duration(n)*time.Second).Format(ncsaTime), write(target), given(referer), given(agent))
		}
		text := line(1, "", "/first", "", "Example/1.0") + line(2, user, target, referer, agent) + line(3, "", "/last", "", "Example/1.0")
		log, ok := Read(text)
		if !ok || len(log.Requests) != 3 {
			t.Fatalf("a log of 3 requests is read as %d, %t: the second is %.200q", len(log.Requests), ok, line(2, user, target, referer, agent))
		}
		if first, last := log.Requests[0], log.Requests[2]; first.Path != "/first" || last.Path != "/last" {
			t.Errorf("the requests around it are read as %q and %q", first, last)
		}
		r := log.Requests[1]
		if want := at.Add(2 * time.Second); !r.Time.Equal(want) || r.Client != "203.0.113.7" || r.Method != "GET" || r.Status != 200 {
			t.Errorf("the request is read as %q, and not at %v", r, want)
		}
		for _, field := range []struct{ name, got, sent string }{{"user", r.User, user}, {"referer", r.Referer, referer}, {"agent", r.Agent, agent}} {
			want := kept(field.sent, '\\')
			// A hyphen is how a server writes that there is none.
			if want == "-" {
				want = ""
			}
			if field.got != want {
				t.Errorf("the %s %q is read as %q", field.name, want, field.got)
			}
		}
		path, query, _ := strings.Cut(target, "?")
		if r.Path != kept(percentDecoded(path), '%') || r.Query != kept(queryDecoded(query), '%') {
			t.Errorf("the target %q is read as %q and %q", target, r.Path, r.Query)
		}
	})
}

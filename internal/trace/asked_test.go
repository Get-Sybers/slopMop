package trace

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/get-sybers/slopmop/internal/evidence"
	"github.com/get-sybers/slopmop/internal/tooling"
	"github.com/get-sybers/slopmop/internal/vars"
	"github.com/get-sybers/slopmop/internal/weblog"
)

// tied builds the timeline of files with the tables a tie reads: the fields
// a file reads of a request, and a path with "/i014_" in it as one that
// names an intent.
func tied(t *testing.T, files []evidence.File, texts map[string]string) map[string]Step {
	t.Helper()
	tables := loadTables(t)
	var err error
	if tables.Tooling, err = tooling.Load(); err != nil {
		t.Fatal(err)
	}
	if tables.Fields, err = vars.LoadFields(); err != nil {
		t.Fatal(err)
	}
	tables.Named = func(path string) bool { return strings.Contains(path, "/i014_") }
	steps := map[string]Step{}
	for _, s := range Build(files, texts, tables).Steps {
		steps[s.File.Path] = s
	}
	return steps
}

// request is a line of a combined log of 8 September 2026.
func request(client, clock, method, target string, status int) string {
	return fmt.Sprintf("%s - - [08/Sep/2026:%s +0000] \"%s %s HTTP/1.1\" %d 10 \"-\" \"Example Browser/2.0\"\n", client, clock, method, target, status)
}

// A request uses a file when its path or a value of its query names it and
// one of the two shows something. A visitor's request for a file that shows
// nothing, a path the server did not find and a name two files fit tie none.
func TestBuildTiesRequestsToFiles(t *testing.T) {
	const (
		page   = "srv/www/item.php"
		note   = "srv/www/uploads/i014_note.txt"
		script = "srv/www/tools/setup.sh"
		first  = "srv/www/a/index.php"
		second = "srv/www/b/index.php"
		log    = "var/log/nginx/access.log"
	)
	files := []evidence.File{
		{Path: page, Role: evidence.Other},
		{Path: note, Role: evidence.Output},
		{Path: script, Role: evidence.Script},
		{Path: first, Role: evidence.Other},
		{Path: second, Role: evidence.Other},
		{Path: log, Role: evidence.Output},
	}
	texts := map[string]string{
		page:   "<?php\n$id = $_GET['id'];\n$row = find($id, $_REQUEST[\"view\"], $_POST['token']);\n",
		note:   "ok\n",
		script: "useradd -m svc\n",
		first:  "<?php echo 1;\n",
		second: "<?php echo 2;\n",
		log: request("198.51.100.20", "03:00:00", "GET", "/item.php?id=7", 200) +
			request("203.0.113.77", "03:39:00", "GET", "/uploads/i014_note.txt", 404) +
			request("203.0.113.77", "03:41:01", "GET", "/item.php?id=1%20AND%205361=5361&view=full&token=x", 200) +
			request("203.0.113.77", "03:42:00", "GET", "/uploads/i014_note.txt", 200) +
			request("198.51.100.21", "03:43:00", "GET", "/tools/setup.sh", 200) +
			request("203.0.113.77", "03:44:00", "GET", "/index.php?id=1%20AND%205361=5361", 200) +
			request("203.0.113.77", "03:45:00", "GET", "/a/index.php?id=1%20AND%205361=5361", 200) +
			request("198.51.100.22", "03:46:00", "GET", "/view?page=tools/setup.sh", 200) +
			request("198.51.100.23", "03:47:00", "GET", "/other/setup.sh", 200),
	}
	steps := tied(t, files, texts)
	type asked struct {
		line      int
		at        time.Time
		client    string
		variables []string
	}
	for _, tt := range []struct {
		path string
		want []asked
	}{
		{page, []asked{{3, clock(3, 41, 1), "203.0.113.77", []string{"id", "view"}}}},
		{note, []asked{{4, clock(3, 42, 0), "203.0.113.77", nil}}},
		{script, []asked{{5, clock(3, 43, 0), "198.51.100.21", nil}, {8, clock(3, 46, 0), "198.51.100.22", nil}}},
		{first, []asked{{7, clock(3, 45, 0), "203.0.113.77", nil}}},
		{second, nil},
		{log, nil},
	} {
		t.Run(tt.path, func(t *testing.T) {
			q := steps[tt.path].Requests
			var got []asked
			for _, a := range q.Kept {
				if a.Log != log || !strings.Contains(a.Text, a.Client) {
					t.Errorf("the request on line %d stands in %q as %q", a.Line, a.Log, a.Text)
				}
				got = append(got, asked{a.Line, a.At, a.Client, a.Variables})
			}
			same := slices.EqualFunc(got, tt.want, func(x, y asked) bool {
				return x.line == y.line && x.at.Equal(y.at) && x.client == y.client && slices.Equal(x.variables, y.variables)
			})
			if !same || q.Count != len(tt.want) {
				t.Fatalf("%d requests use it: %+v, want %+v", q.Count, got, tt.want)
			}
			if len(tt.want) > 0 && (!q.First.Equal(tt.want[0].at) || !q.Last.Equal(tt.want[len(tt.want)-1].at)) {
				t.Errorf("it is used from %s until %s", q.First, q.Last)
			}
		})
	}
	if want := []string{first, page, script, note}; !slices.Equal(steps[log].Asks, want) {
		t.Errorf("the log asks %q, want %q", steps[log].Asks, want)
	}
	if asks := steps[page].Asks; asks != nil {
		t.Errorf("a file that is no log asks %q", asks)
	}
}

// A file keeps the earliest of the requests that use it, by the times of the
// requests, and counts them all.
func TestBuildKeepsTheEarliestRequests(t *testing.T) {
	const script, log = "srv/www/tools/setup.sh", "access.log"
	var lines strings.Builder
	for i := range 30 {
		lines.WriteString(request(fmt.Sprintf("198.51.100.%d", i%3+1), fmt.Sprintf("03:%02d:00", 29-i), "GET", "/tools/setup.sh", 200))
	}
	files := []evidence.File{{Path: script, Role: evidence.Script}, {Path: log, Role: evidence.Output}}
	q := tied(t, files, map[string]string{script: "useradd -m svc\n", log: lines.String()})[script].Requests
	if q.Count != 30 || len(q.Kept) != maxAsked || !q.First.Equal(clock(3, 0, 0)) || !q.Last.Equal(clock(3, 29, 0)) {
		t.Fatalf("%d requests from %s until %s, %d kept", q.Count, q.First, q.Last, len(q.Kept))
	}
	for i, a := range q.Kept {
		if !a.At.Equal(clock(3, i, 0)) || a.Line != 30-i {
			t.Errorf("the request kept at %d is that of %s on line %d", i, a.At, a.Line)
		}
	}
}

// The step of a log has the times of its requests: of each line it keeps,
// and of the first and the last that show an activity, a tactic, a tool and
// an indicator. A log that gives no time and a file that is no log have none.
func TestBuildDatesALogByItsRequests(t *testing.T) {
	const log, bare, script = "var/log/nginx/access.log", "logs/u_ex1.log", "scan.sh"
	scanner := func(clock, target string, status int) string {
		return fmt.Sprintf("203.0.113.77 - - [08/Sep/2026:%s +0000] \"GET %s HTTP/1.1\" %d 10 \"-\" \"Fuzz Faster U Fool v2.1.0-dev\"\n", clock, target, status)
	}
	files := []evidence.File{
		{Path: log, Role: evidence.Output},
		{Path: bare, Role: evidence.Output},
		{Path: script, Role: evidence.Script},
	}
	texts := map[string]string{
		log: scanner("03:10:00", "/a", 404) +
			request("198.51.100.20", "03:11:00", "GET", "/", 200) +
			request("203.0.113.77", "03:12:00", "GET", "/item?id=1%20AND%205361=5361", 200) +
			scanner("03:20:00", "/b", 404) +
			request("203.0.113.77", "03:30:00", "GET", "/item?id=2%20AND%207488=7488", 200),
		bare:   "#Fields: cs-method cs-uri-stem cs-uri-query c-ip\nGET /item id=1+AND+5361=5361 203.0.113.77\n",
		script: "useradd -m svc\n",
	}
	steps := tied(t, files, texts)
	s := steps[log]
	for name, got := range map[string]func() (Span, bool){
		"the activity":   func() (Span, bool) { return s.Showing("SqlInjectionRequest") },
		"its tactic":     func() (Span, bool) { return s.During("InitialAccess") },
		"the tool":       func() (Span, bool) { return s.Sending("ffuf") },
		"its tactic too": func() (Span, bool) { return s.During("Reconnaissance") },
		"the client":     func() (Span, bool) { return s.Held(matchOf(t, s, "IPv4", "203.0.113.77")) },
		"the user agent": func() (Span, bool) { return s.Held(matchOf(t, s, UserAgent, "Fuzz Faster U Fool v2.1.0-dev")) },
	} {
		want := map[string]Span{
			"the activity":   {clock(3, 12, 0), clock(3, 30, 0)},
			"its tactic":     {clock(3, 12, 0), clock(3, 30, 0)},
			"the tool":       {clock(3, 10, 0), clock(3, 20, 0)},
			"its tactic too": {clock(3, 10, 0), clock(3, 20, 0)},
			"the client":     {clock(3, 10, 0), clock(3, 30, 0)},
			"the user agent": {clock(3, 10, 0), clock(3, 20, 0)},
		}[name]
		if span, dated := got(); !dated || !span.First.Equal(want.First) || !span.Last.Equal(want.Last) {
			t.Errorf("%s is shown from %s until %s (%v), want %s until %s", name, span.First, span.Last, dated, want.First, want.Last)
		}
	}
	if at, is := s.At(3); !is || !at.Equal(clock(3, 12, 0)) {
		t.Errorf("the request on line 3 has the time %s (%v)", at, is)
	}
	if _, is := s.At(2); is {
		t.Error("a line the step does not keep has a time")
	}
	if len(s.Sent) != 2 || !s.Sent[0].At.Equal(clock(3, 10, 0)) || !s.Sent[1].At.Equal(clock(3, 20, 0)) {
		t.Errorf("the requests of the tool are %+v", s.Sent)
	}
	if _, dated := s.Showing("WordlistScan"); dated {
		t.Error("an activity the log does not show has a time")
	}
	timeless := steps[bare]
	if _, dated := timeless.Showing("SqlInjectionRequest"); dated || len(timeless.Activities) != 1 {
		t.Errorf("a log that gives no time dates what it shows (%v), which is %q", dated, activityNames(timeless))
	}
	if _, is := timeless.At(2); is {
		t.Error("a request with no time has one")
	}
	plain := steps[script]
	if _, dated := plain.Showing("AccountCreation"); dated || len(plain.Activities) != 1 {
		t.Errorf("a script dates what it shows (%v), which is %q", dated, activityNames(plain))
	}
	if _, is := plain.At(1); is {
		t.Error("a line of a script has a time of its own")
	}
}

// A web-server log stands in the timeline at the time of its first request
// and takes no time from its file; one whose requests give no time has none.
// Any other file stands at the time of the file.
func TestBuildPlacesALogByItsFirstRequest(t *testing.T) {
	const log, bare, before, after = "var/log/nginx/access.log", "logs/u_ex1.log", "a.sh", "z.sh"
	written := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	files := []evidence.File{
		{Path: log, Role: evidence.Output, Modified: written},
		{Path: bare, Role: evidence.Output, Modified: written},
		{Path: before, Role: evidence.Script, Modified: clock(3, 0, 0)},
		{Path: after, Role: evidence.Script, Modified: clock(4, 0, 0)},
	}
	texts := map[string]string{
		log: request("198.51.100.20", "03:30:00", "GET", "/", 200) +
			request("203.0.113.77", "03:10:00", "GET", "/item?id=1%20AND%205361=5361", 200),
		bare:   "#Fields: cs-method cs-uri-stem cs-uri-query c-ip\nGET /item id=1+AND+5361=5361 203.0.113.77\n",
		before: "useradd -m svc\n",
		after:  "useradd -m svc\n",
	}
	tables := loadTables(t)
	var order []string
	steps := map[string]Step{}
	for _, s := range Build(files, texts, tables).Steps {
		order = append(order, s.File.Path)
		steps[s.File.Path] = s
	}
	if want := []string{bare, before, log, after}; !slices.Equal(order, want) {
		t.Errorf("the steps stand in the order %q, want %q", order, want)
	}
	for _, tt := range []struct {
		path       string
		time, file time.Time
		turn       int
	}{
		{log, clock(3, 10, 0), time.Time{}, 1},
		{bare, time.Time{}, time.Time{}, 0},
		{before, clock(3, 0, 0), clock(3, 0, 0), 1},
		{after, clock(4, 0, 0), clock(4, 0, 0), 2},
	} {
		s := steps[tt.path]
		if !s.Time().Equal(tt.time) || !s.FileTime().Equal(tt.file) || s.Turn != tt.turn {
			t.Errorf("%s stands at %s in turn %d and takes %s from its file, want %s in turn %d and %s",
				tt.path, s.Time(), s.Turn, s.FileTime(), tt.time, tt.turn, tt.file)
		}
	}
}

// matchOf is the place of an indicator among the matches of a step.
func matchOf(t *testing.T, s Step, kind, value string) int {
	t.Helper()
	for i, m := range s.Matches {
		if m.Type == kind && m.Value == value {
			return i
		}
	}
	t.Fatalf("the step holds no %s %q", kind, value)
	return -1
}

// A name fits a file where the name of the file ends it and the folders
// before agree as far as both go, whatever the case of its letters.
func TestNamed(t *testing.T) {
	index := func(paths ...string) map[string]*links {
		byName := map[string]*links{}
		for i, path := range paths {
			parts := pathParts(path)
			name := parts[len(parts)-1]
			if byName[name] == nil {
				byName[name] = &links{}
			}
			marked := !strings.HasPrefix(path, "quiet/")
			byName[name].files = append(byName[name].files, link{step: i, parts: parts, marked: marked})
			byName[name].marked = byName[name].marked || marked
		}
		return byName
	}
	byName := index("var/www/html/pub/media/x.php", "srv/other/y.php", "uploads/z.php", "quiet/app/q.php", "a/dup.php", "b/dup.php",
		`C:\inetpub\wwwroot\Up.aspx`, "quiet/one/w.php", "two/w.php")
	for _, tt := range []struct {
		name        string
		path, query string
		status      int
		shows       bool
		want        []int
	}{
		{"the whole path of the request", "/pub/media/x.php", "", 200, false, []int{0}},
		{"the name alone", "/x.php", "", 200, false, []int{0}},
		{"another case", "/PUB/Media/X.PHP", "", 200, false, []int{0}},
		{"a folder that differs", "/blog/media/x.php", "", 200, false, nil},
		{"a file below the folder that was read", "/media/uploads/z.php", "", 200, false, []int{2}},
		{"a path the server did not find", "/pub/media/x.php", "", 404, false, nil},
		{"a file that shows nothing, asked by a visitor", "/app/q.php", "", 200, false, nil},
		{"a file that shows nothing, asked by a request that shows something", "/app/q.php", "", 200, true, []int{3}},
		{"two files that fit alike", "/dup.php", "", 200, true, nil},
		{"one of two files, by its folder", "/b/dup.php", "", 200, true, []int{5}},
		{"a value that is a path", "/view", "page=media/x.php&n=1", 200, false, []int{0}},
		{"a value that is a name with an extension", "/view", "f=y.php", 200, false, []int{1}},
		{"a value with steps upward", "/view", "f=../../srv/other/y.php", 404, false, []int{1}},
		{"an address in a value", "/fetch", "u=http://203.0.113.5/pub/media/x.php", 200, false, []int{0}},
		{"a word of a command in a value", "/run", "c=cat /srv/other/y.php | head", 200, false, []int{1}},
		{"a value that is a word", "/view", "f=x", 200, false, nil},
		{"a path and a value", "/x.php", "next=/uploads/z.php", 200, false, []int{0, 2}},
		{"a path of Windows", "/up.aspx", "", 200, false, []int{6}},
		{"two files, one of which shows something", "/w.php", "", 200, false, nil},
		{"the one of them that shows something, by its folder", "/two/w.php", "", 200, false, []int{8}},
		{"the one of them that shows nothing, by its folder", "/one/w.php", "", 200, false, nil},
		{"an address with a query of its own", "/fetch", "u=http://203.0.113.5/srv/other/y.php?v=2#top", 200, false, []int{1}},
		{"a query that sets no variable", "/view", "/srv/other/y.php", 200, false, []int{1}},
		{"no name", "/", "", 200, true, nil},
	} {
		got := named(weblog.Request{Path: tt.path, Query: tt.query, Status: tt.status}, tt.shows, byName)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: %s?%s names %v, want %v", tt.name, tt.path, tt.query, got, tt.want)
		}
	}
}

// Where a run reads a window of time, a log gives the requests whose own
// time is in it, on the lines they have in the file, and counts the others.
func TestBuildReadsTheRequestsOfAWindow(t *testing.T) {
	const log = "var/log/nginx/access.log"
	injected := func(clock string) string {
		return request("203.0.113.77", clock, "GET", "/item?id=1%20AND%205361=5361", 200)
	}
	text := request("198.51.100.20", "03:00:00", "GET", "/", 200) + injected("03:10:00") + injected("03:20:00") + injected("03:30:00")
	files := []evidence.File{{Path: log, Role: evidence.Output, Modified: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}
	for _, tt := range []struct {
		name        string
		from, until time.Time
		lines       []int
		unread      int
		began       time.Time
	}{
		{"no window", time.Time{}, time.Time{}, []int{2, 3, 4}, 0, clock(3, 0, 0)},
		{"both sides", clock(3, 15, 0), clock(3, 25, 0), []int{3}, 3, clock(3, 20, 0)},
		{"both ends counted in", clock(3, 10, 0), clock(3, 20, 0), []int{2, 3}, 2, clock(3, 10, 0)},
		{"from alone", clock(3, 25, 0), time.Time{}, []int{4}, 3, clock(3, 30, 0)},
		{"until alone", time.Time{}, clock(3, 5, 0), nil, 3, clock(3, 0, 0)},
		{"nothing in it", clock(5, 0, 0), clock(6, 0, 0), nil, 4, time.Time{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tables := loadTables(t)
			tables.From, tables.Until = tt.from, tt.until
			s := Build(files, map[string]string{log: text}, tables).Steps[0]
			var lines []int
			for _, hit := range s.Activities {
				for _, e := range hit.Evidence {
					lines = append(lines, e.Line)
				}
			}
			if !slices.Equal(lines, tt.lines) || s.Unread != tt.unread || !s.Time().Equal(tt.began) || s.Log == "" {
				t.Errorf("lines %v show something, %d requests are not read and the log stands at %s; want %v, %d and %s",
					lines, s.Unread, s.Time(), tt.lines, tt.unread, tt.began)
			}
		})
	}
	bare := "#Fields: cs-method cs-uri-stem cs-uri-query c-ip\nGET /item id=1+AND+5361=5361 203.0.113.77\n"
	tables := loadTables(t)
	tables.From = clock(3, 0, 0)
	if s := Build(files, map[string]string{log: bare}, tables).Steps[0]; s.Unread != 1 || len(s.Activities) != 0 {
		t.Errorf("a request with no time is in a window: %d not read, %q shown", s.Unread, activityNames(s))
	}
}

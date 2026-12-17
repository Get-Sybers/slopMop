package weblog

import (
	"strings"
	"testing"
	"time"

	"github.com/get-sybers/slopmop/internal/golden"
)

// The sample lines of Microsoft's page on the format of the error log, each
// on one line, and two lines as a later server writes them: with the queue
// after the reason, and with the stream before the status.
const errorLog = "2002-07-05 18:45:09 172.31.77.6 2094 172.31.77.6 80 HTTP/1.1 GET /qos/1kbfile.txt 503 - ConnLimit\r\n" +
	"2002-07-05 19:51:59 127.0.0.1 2780 127.0.0.1 80 HTTP/1.1 GET /ThisIsMyUrl.htm 400 - Hostname\r\n" +
	"2002-07-05 19:53:00 127.0.0.1 2894 127.0.0.1 80 HTTP/2.0 GET / 505 - Version_N/S\r\n" +
	"2002-07-05 20:06:01 172.31.77.6 64388 127.0.0.1 80 - - - - - Timer_MinBytesPerSecond\r\n" +
	"\r\n" +
	"2026-12-09 14:20:58 203.0.113.77 52011 192.0.2.20 443 HTTP/1.1 GET /a%20b/x.aspx?q=1+2 400 1 URL DefaultAppPool\r\n" +
	"2026-12-09 14:41:05 2001:db8::9%4 40710 192.0.2.20 443 HTTP/1.1 GET /app/page.aspx 3 - 1 Connection_Abandoned_By_AppPool DefaultAppPool\r\n"

// The same log with the directives a server writes before it: the fields are read by their names.
const namedErrorLog = "#Software: Microsoft HTTP API 2.0\r\n" +
	"#Version: 1.0\r\n" +
	"#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid sc-status s-siteid s-reason s-queuename\r\n" +
	"2026-12-09 13:40:02 192.0.2.61 50112 192.0.2.20 443 - - - - - - Timer_ConnectionIdle -\r\n" +
	"2026-12-09 14:20:58 203.0.113.77 52011 192.0.2.20 443 HTTP/1.1 GET /a%20b/x.aspx?q=1+2 - 400 - URL -\r\n" +
	"2026-12-09 14:41:05 203.0.113.9 40710 192.0.2.20 443 HTTP/1.1 GET /app/page.aspx 3 - 1 Connection_Abandoned_By_AppPool DefaultAppPool\r\n"

func TestReadHTTPError(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	log, ok := Read(errorLog)
	if !ok || log.Format != FormatHTTPError || log.Lines != 7 {
		t.Fatalf("Read = %q %v lines %d, want httperr, 7 lines", log.Format, ok, log.Lines)
	}
	checkRequests(t, log.Requests, []Request{
		{Line: 1, Time: at("2002-07-05T18:45:09Z"), Client: "172.31.77.6", Method: "GET", Path: "/qos/1kbfile.txt", Status: 503, Reason: "ConnLimit"},
		{Line: 2, Time: at("2002-07-05T19:51:59Z"), Client: "127.0.0.1", Method: "GET", Path: "/ThisIsMyUrl.htm", Status: 400, Reason: "Hostname"},
		{Line: 3, Time: at("2002-07-05T19:53:00Z"), Client: "127.0.0.1", Method: "GET", Path: "/", Status: 505, Reason: "Version_N/S"},
		{Line: 4, Time: at("2002-07-05T20:06:01Z"), Client: "172.31.77.6", Reason: "Timer_MinBytesPerSecond"},
		{Line: 6, Time: at("2026-12-09T14:20:58Z"), Client: "203.0.113.77", Method: "GET", Path: "/a b/x.aspx", Query: "q=1 2", Status: 400, Reason: "URL"},
		{Line: 7, Time: at("2026-12-09T14:41:05Z"), Client: "2001:db8::9%4", Method: "GET", Path: "/app/page.aspx", Reason: "Connection_Abandoned_By_AppPool"},
	})
	golden.Check(t, "httperr", []byte(log.Text()))

	named, ok := Read(namedErrorLog)
	if !ok || named.Format != FormatHTTPError {
		t.Fatalf("Read of a log that names its fields = %q %v, want httperr", named.Format, ok)
	}
	checkRequests(t, named.Requests, []Request{
		{Line: 4, Time: at("2026-12-09T13:40:02Z"), Client: "192.0.2.61", Reason: "Timer_ConnectionIdle"},
		{Line: 5, Time: at("2026-12-09T14:20:58Z"), Client: "203.0.113.77", Method: "GET", Path: "/a b/x.aspx", Query: "q=1 2", Status: 400, Reason: "URL"},
		{Line: 6, Time: at("2026-12-09T14:41:05Z"), Client: "203.0.113.9", Method: "GET", Path: "/app/page.aspx", Reason: "Connection_Abandoned_By_AppPool"},
	})
	if got, want := named.Requests[1].String(), "2026-12-09T14:20:58Z 203.0.113.77 GET 400:URL /a b/x.aspx?q=1 2"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	if got, want := named.Requests[0].String(), "2026-12-09T13:40:02Z 192.0.2.61 - -:Timer_ConnectionIdle -"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	// A log of IIS that names a target and a query apart gives no reason, and is no error log.
	if log, ok := Read(w3cLog); !ok || log.Format != FormatW3C || log.Requests[0].Reason != "" {
		t.Errorf("Read of a W3C log = %q %v, want w3c with no reason", log.Format, ok)
	}
}

// A text is an error log only when every line of it is a request of one: a
// date, a time, two addresses with their ports, and a status of three digits.
func TestHTTPErrorRecognition(t *testing.T) {
	const line = "2026-12-09 14:20:58 203.0.113.77 52011 192.0.2.20 443 HTTP/1.1 GET /x 400 - URL"
	for _, tt := range []struct {
		name, text string
		want       bool
	}{
		{"one request", line + "\n", true},
		{"the queue after the reason", line + " DefaultAppPool\n", true},
		{"the stream before the status", strings.Replace(line, " 400 ", " 5 400 ", 1) + " DefaultAppPool\n", true},
		{"a last line cut short", line + "\n2026-12-09 14:2", true},
		{"a last line cut in its fields", line + "\n2026-12-09 14:20:59 203.0.113.77 5201", true},
		{"a field too many", line + " a b c\n", false},
		{"a field too few", strings.TrimSuffix(line, " URL") + "\n", false},
		{"no date", strings.Replace(line, "2026-12-09", "yesterday", 1) + "\n", false},
		{"a status of words", strings.Replace(line, " 400 ", " bad ", 1) + "\n", false},
		{"a version that is none", strings.Replace(line, "HTTP/1.1", "GOPHER", 1) + "\n", false},
		{"a port of letters", strings.Replace(line, " 52011 ", " http ", 1) + "\n", false},
		{"a client that is no address", strings.Replace(line, "203.0.113.77", "(none)", 1) + "\n", false},
		{"prose after a request", line + "\nsee above\n", false},
		{"a line cut short that is not the last", "2026-12-09 14:2\n" + line + "\n", false},
		{"a line over the limit", strings.Replace(line, "/x", "/"+strings.Repeat("a", MaxLine), 1) + "\n", false},
	} {
		if got := IsLog(tt.text); got != tt.want {
			t.Errorf("%s: IsLog = %v, want %v", tt.name, got, tt.want)
		}
		if _, got := Read(tt.text); got != tt.want {
			t.Errorf("%s: Read = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// HTTP.sys answers a request itself for the reasons the table lists; any
// other reason, and a request of another log, is no refusal.
func TestReasons(t *testing.T) {
	reasons, err := LoadReasons()
	if err != nil {
		t.Fatal(err)
	}
	for reason, want := range map[string]bool{
		"URL": true, "BadRequest": true, "url_length": true, "Version_N/S": true, "QueueFull": true, "Timer_HeaderWait": true,
		"AppOffline": true, "Connection_Abandoned_By_AppPool": false, "Connection_Dropped": false,
		"Timer_MinBytesPerSecond": false, "Internal": false, "Something_New": false, "": false,
	} {
		if got := reasons.Refused(Request{Reason: reason}); got != want {
			t.Errorf("Refused(%q) = %v, want %v", reason, got, want)
		}
	}
	if (Reasons{}).Refused(Request{Reason: "URL"}) {
		t.Error("a table with no reason refuses a request")
	}
	for name, tt := range map[string][2]string{
		"not json":        {`{`, "reasons.json"},
		"an unknown key":  {`{"refused": ["URL"], "more": 1}`, "unknown field"},
		"trailing data":   {`{"refused": ["URL"]}{}`, "trailing data"},
		"no reasons":      {`{"refused": []}`, "no reasons"},
		"an empty reason": {`{"refused": [""]}`, "empty, holds a space or is given twice"},
		"a space":         {`{"refused": ["Bad Request"]}`, "empty, holds a space or is given twice"},
		"a reason twice":  {`{"refused": ["URL", "url"]}`, "empty, holds a space or is given twice"},
	} {
		if _, err := decodeReasons([]byte(tt[0])); err == nil || !strings.Contains(err.Error(), tt[1]) {
			t.Errorf("%s: error = %v, want one containing %q", name, err, tt[1])
		}
	}
}

package activity

import (
	"fmt"
	"strings"
	"testing"
)

// spreadForms are records of a connection or a request with the place left
// to fill in, and the activity a spread of them shows from least places on.
//
//nolint:gochecknoglobals // a table shared by two tests
var spreadForms = map[string]spreadForm{
	"tcpdump":          {"NetworkServiceDiscovery", 10, "10:15:00.000001 IP 10.0.0.5.51234 > 10.0.0.9.%d: Flags [S], seq 1, win 1024, length 0"},
	"netfilter":        {"NetworkServiceDiscovery", 10, "kernel: IN=eth0 OUT= SRC=10.0.0.5 DST=10.0.0.9 LEN=44 TTL=40 ID=1 PROTO=TCP SPT=51234 DPT=%d WINDOW=1024 RES=0x00 SYN URGP=0"},
	"sysmon":           {"NetworkServiceDiscovery", 10, "<Data Name='SourceIp'>10.0.0.5</Data><Data Name='DestinationIp'>10.0.0.9</Data><Data Name='DestinationPort'>%d</Data>"},
	"ecs":              {"NetworkServiceDiscovery", 10, `{"source":{"ip":"10.0.0.5","port":51234},"destination":{"ip":"10.0.0.9","port":%d},"event":{"code":"3"}}`},
	"auditd read":      {"NetworkServiceDiscovery", 10, "type=SOCKADDR msg=audit(03/01/2025 10:15:00.000:77) : saddr={ saddr_fam=inet laddr=10.0.0.9 lport=%d }"},
	"auditd":           {"NetworkServiceDiscovery", 10, "type=SOCKADDR msg=audit(1740824100.000:77): saddr=0200%04X0A0000090000000000000000"},
	"zeek":             {"NetworkServiceDiscovery", 10, "1740824100.000000\tCabc\t10.0.0.5\t51234\t10.0.0.9\t%d\ttcp\t-\t-\t-\t-\tREJ\tT\tF"},
	"windows firewall": {"NetworkServiceDiscovery", 10, "2025-03-01 10:15:00 DROP TCP 10.0.0.5 10.0.0.9 51234 %d 0 - 0 0 0 - - - RECEIVE"},
	"netflow":          {"NetworkServiceDiscovery", 10, "2025-03-01 10:15:00.000     0.000 TCP        10.0.0.5:51234 ->       10.0.0.9:%d        1       44     1"},
	"strace":           {"NetworkServiceDiscovery", 10, `connect(3, {sa_family=AF_INET, sin_port=htons(%d), sin_addr=inet_addr("10.0.0.9")}, 16) = -1 ECONNREFUSED`},
	"request":          {"WordlistScan", 30, "2026-09-08T03:12:44Z 203.0.113.77 GET 404 /w%d?x=1 2"},
}

type spreadForm struct {
	activity string
	least    int
	form     string
}

// record writes a form once for each port from first to last.
func record(form string, first, last int) string {
	var b strings.Builder
	for port := first; port <= last; port++ {
		fmt.Fprintf(&b, form+"\n", port)
	}
	return b.String()
}

// A record of connections shows a scan where one host is reached at ten
// ports or more, and a log where one client misses thirty paths or more.
// Fewer places, or one place many times, is a visit.
func TestDetectSpread(t *testing.T) {
	table, err := LoadActivities()
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range spreadForms {
		scanned := func(text string) int {
			for _, hit := range table.Detect(text) {
				if hit.Name == f.activity {
					return hit.Lines
				}
			}
			return 0
		}
		if got := scanned(record(f.form, 20, 21+f.least)); got != f.least+2 {
			t.Errorf("%s: %d places show %d lines, want all", name, f.least+2, got)
		}
		if got := scanned(record(f.form, 20, 18+f.least)); got != 0 {
			t.Errorf("%s: %d places show %d lines, want none", name, f.least-1, got)
		}
		if got := scanned(strings.Repeat(fmt.Sprintf(f.form+"\n", 443), 40)); got != 0 {
			t.Errorf("%s: one place reached 40 times shows %d lines, want none", name, got)
		}
		// The lines of a scan count; those of a visit beside it do not.
		other := strings.NewReplacer("10.0.0.9", "10.0.0.77", "0A000009", "0A00004D", "203.0.113.77", "198.51.100.20").Replace(record(f.form, 443, 445))
		if got := scanned(record(f.form, 20, 21+f.least) + other); got != f.least+2 {
			t.Errorf("%s: a scan beside a visit shows %d lines, want %d", name, got, f.least+2)
		}
	}
	// A large text is searched by its literals, as a small one is.
	large := strings.Repeat("a line that reaches nothing\n", 2000) + record(spreadForms["tcpdump"].form, 1, 300)
	if hits := table.Detect(large); len(hits) != 1 || hits[0].Name != "NetworkServiceDiscovery" || hits[0].Lines != 300 {
		t.Errorf("a scan in a large text shows %+v, want NetworkServiceDiscovery on 300 lines", hits)
	}
}

// Each pattern of a spread reads one form, and holds a literal to find it by.
func TestSpreadPatterns(t *testing.T) {
	table, err := LoadActivities()
	if err != nil {
		t.Fatal(err)
	}
	patterns := 0
	for _, a := range table.activities {
		for _, p := range a.spread {
			patterns++
			if len(p.literals) == 0 {
				t.Errorf("%s: %s has no literal, so it is tried on every line", a.name, p.rx)
			}
			read := 0
			for _, f := range spreadForms {
				if line := fmt.Sprintf(f.form, 22); p.rx.MatchString(line) {
					read++
					held := false
					for _, lit := range p.literals {
						held = held || strings.Contains(strings.ToLower(line), string(lit))
					}
					if !held {
						t.Errorf("%s: %s matches %q, which holds none of %q", a.name, p.rx, line, p.literals)
					}
				}
			}
			if read != 1 {
				t.Errorf("%s: %s reads %d forms, want one", a.name, p.rx, read)
			}
		}
	}
	if patterns != len(spreadForms) {
		t.Errorf("the table holds %d patterns of a spread and the forms %d", patterns, len(spreadForms))
	}
}

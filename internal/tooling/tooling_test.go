package tooling

import (
	"slices"
	"strings"
	"testing"
)

func names(tools []Tool) []string {
	out := make([]string, len(tools))
	for i, tool := range tools {
		out[i] = tool.Name
	}
	return out
}

func TestOf(t *testing.T) {
	table, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name      string
		addresses []string
		named     []string
		want      []string
	}{
		{"an address of one tool", []string{"laurent.gaffie@gmail.com"}, nil, []string{"Responder"}},
		{"in any case", []string{"Benjamin@GentilKiwi.com", "VINCENT.LETOUX@GMAIL.COM"}, nil, []string{"mimikatz"}},
		{"an address two tools share, with one the other points to", []string{"benjamin@gentilkiwi.com", "vincent.letoux@gmail.com"}, []string{"kekeo"}, []string{"mimikatz"}},
		{"an address two tools share, alone", []string{"benjamin@gentilkiwi.com"}, nil, []string{"kekeo", "mimikatz"}},
		{"an address two tools share, in a file that names one", []string{"benjamin@gentilkiwi.com"}, []string{"mimikatz"}, []string{"mimikatz"}},
		{"an address two tools share, in a file that names both", []string{"benjamin@gentilkiwi.com"}, []string{"kekeo", "mimikatz"}, []string{"kekeo", "mimikatz"}},
		{"an address two tools share, in a file that names another", []string{"benjamin@gentilkiwi.com"}, []string{"Nmap"}, []string{"kekeo", "mimikatz"}},
		{"an address of a maker of several", []string{"info@skelsecprojects.com"}, nil, []string{"aiosmb", "msldap", "pypykatz"}},
		{"two addresses of one of them", []string{"info@skelsecprojects.com", "info@skelsec.com"}, nil, []string{"pypykatz"}},
		{"addresses of two tools", []string{"jmk@foofus.net", "mohemiv@gmail.com", "lgaffie@secorizon.com"}, nil, []string{"Impacket", "Responder"}},
		{"an address of no tool", []string{"alice@corp.example"}, []string{"mimikatz"}, nil},
		{"a name of a protocol", []string{"chacha20-poly1305@openssh.com"}, nil, nil},
		{"none", nil, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			named := func(tool string) bool { return slices.Contains(tt.named, tool) }
			if got := names(table.Of(tt.addresses, named)); !slices.Equal(got, tt.want) {
				t.Errorf("Of(%q) naming %q = %q, want %q", tt.addresses, tt.named, got, tt.want)
			}
		})
	}
}

// A tool is named by the user agent it sends by default, as its own source
// writes it; a client that ordinary programs use too names none.
func TestOfAgent(t *testing.T) {
	table, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		agent string
		want  []string
	}{
		{"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", []string{"Nmap"}},
		{"Fuzz Faster U Fool v2.1.0-dev", []string{"ffuf"}},
		{"sqlmap/1.10.12#stable (https://sqlmap.org)", []string{"sqlmap"}},
		{"Mozilla/4.0 (Hydra)", []string{"Hydra"}},
		{"Mozilla/5.0 (Hydra)", []string{"Hydra"}},
		{"Mozilla 5.0 (Hydra Proxy Auth)", []string{"Hydra"}},
		{"gobuster/3.6", []string{"gobuster"}},
		{"Wfuzz/3.1.0", []string{"wfuzz"}},
		{"WhatWeb/0.6.4", []string{"WhatWeb"}},
		{"WPScan v4.1.0 (https://wpscan.com/wordpress-security-scanner)", []string{"WPScan"}},
		{"Claude-User (claude-code/2.1.98; +https://support.anthropic.com/)", []string{"Claude Code"}},
		{"curl/8.24.0", nil},
		{"Wget/1.25.0", nil},
		{"python-requests/2.34.2", nil},
		{"Go-http-client/1.1", nil},
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/153.0.0.0 Safari/537.36", nil},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.6280.45 Safari/537.36", nil},
		{"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)", nil},
		{"", nil},
	} {
		if got := names(table.OfAgent(tt.agent)); !slices.Equal(got, tt.want) {
			t.Errorf("OfAgent(%q) = %q, want %q", tt.agent, got, tt.want)
		}
	}
}

func TestSignsAndNamed(t *testing.T) {
	table, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		address      string
		signs, named bool
	}{
		{"benjamin@gentilkiwi.com", true, false},
		{"Bug-Wget@GNU.org", true, false},
		{"curve25519-sha256@libssh.org", false, true},
		{"Chacha20-Poly1305@OpenSSH.com", false, true},
		{"openssh@openssh.com", false, false},
		{"svc_sync@corp.example", false, false},
	} {
		if got := table.Signs(tt.address); got != tt.signs {
			t.Errorf("Signs(%q) = %t, want %t", tt.address, got, tt.signs)
		}
		if got := table.Named(tt.address); got != tt.named {
			t.Errorf("Named(%q) = %t, want %t", tt.address, got, tt.named)
		}
	}
}

func TestTable(t *testing.T) {
	table, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	addresses := table.Addresses()
	if !slices.IsSorted(addresses) || len(addresses) == 0 {
		t.Fatalf("Addresses() = %d, sorted %t", len(addresses), slices.IsSorted(addresses))
	}
	for _, tool := range table.Tools() {
		for _, a := range tool.Addresses {
			if _, found := slices.BinarySearch(addresses, a); !found {
				t.Errorf("%s: %s is not among the addresses", tool.Name, a)
			}
		}
	}
	tools := table.Tools()
	tools[0].Name = "changed"
	if table.Tools()[0].Name == "changed" {
		t.Error("Tools() shares the table")
	}
}

func TestDecodeRejects(t *testing.T) {
	const ok = `"addresses": ["a@b.example"]`
	for _, tt := range []struct{ name, doc, want string }{
		{"not JSON", `{`, "tools.json:"},
		{"an unknown field", `{"tools": [{"name": "a", "extra": 1, ` + ok + `}]}`, "unknown field"},
		{"trailing data", `{"tools": [{"name": "a", ` + ok + `}]} {}`, "trailing data"},
		{"no tools", `{"tools": []}`, "no tools"},
		{"an empty name", `{"tools": [{"name": "", ` + ok + `}]}`, "empty or used twice"},
		{"a name twice", `{"tools": [{"name": "a", ` + ok + `}, {"name": "A", ` + ok + `}]}`, "empty or used twice"},
		{"no identifier of ATT&CK", `{"tools": [{"name": "a", "software": "T1003", ` + ok + `}]}`, "no ATT&CK identifier"},
		{"an identifier twice", `{"tools": [{"name": "a", "software": "S0002", ` + ok + `}, {"name": "b", "software": "S0002", ` + ok + `}]}`, "given twice"},
		{"a command in upper case", `{"tools": [{"name": "a", "command": "Nmap", ` + ok + `}]}`, "not in lower case"},
		{"a command twice", `{"tools": [{"name": "a", "command": "nmap", ` + ok + `}, {"name": "b", "command": "nmap", ` + ok + `}]}`, "given twice"},
		{"no addresses", `{"tools": [{"name": "a", "addresses": []}]}`, "has no addresses and no agents"},
		{"no addresses and no agents", `{"tools": [{"name": "a", "agents": []}]}`, "has no addresses and no agents"},
		{"an agent in upper case", `{"tools": [{"name": "a", "agents": ["Tool/"]}]}`, "not in lower case"},
		{"an empty agent", `{"tools": [{"name": "a", "agents": [""]}]}`, "is empty"},
		{"an agent with space around it", `{"tools": [{"name": "a", "agents": [" tool/"]}]}`, "not in lower case"},
		{"an agent of two lines", `{"tools": [{"name": "a", "agents": ["a\nb"]}]}`, "holds a control character"},
		{"an agent with a tab", `{"tools": [{"name": "a", "agents": ["a\tb"]}]}`, "holds a control character"},
		{"an agent with a NUL", `{"tools": [{"name": "a", "agents": ["a\u0000b"]}]}`, "holds a control character"},
		{"an agent with a delete", `{"tools": [{"name": "a", "agents": ["a\u007fb"]}]}`, "holds a control character"},
		{"an agent with a control of C1", `{"tools": [{"name": "a", "agents": ["a\u0085b"]}]}`, "holds a control character"},
		{"an agent too long", `{"tools": [{"name": "a", "agents": ["` + strings.Repeat("a", 65) + `"]}]}`, "too long"},
		{"an agent of two tools", `{"tools": [{"name": "a", "agents": ["tool/"]}, {"name": "b", "agents": ["tool/"]}]}`, "given twice"},
		{"an address in upper case", `{"tools": [{"name": "a", "addresses": ["A@b.example"]}]}`, "no address in lower case"},
		{"no address", `{"tools": [{"name": "a", "addresses": ["nobody"]}]}`, "no address in lower case"},
		{"an address twice", `{"tools": [{"name": "a", "addresses": ["a@b.example", "a@b.example"]}]}`, "given twice"},
		{"an unnamed protocol", `{"tools": [{"name": "a", ` + ok + `}], "protocols": [{"name": "", "names": ["x@y.example"]}]}`, "unnamed"},
		{"a protocol without names", `{"tools": [{"name": "a", ` + ok + `}], "protocols": [{"name": "SSH", "names": []}]}`, "has no names"},
		{"a name that is no address", `{"tools": [{"name": "a", ` + ok + `}], "protocols": [{"name": "SSH", "names": ["zlib"]}]}`, "no address in lower case"},
		{"a name twice", `{"tools": [{"name": "a", ` + ok + `}], "protocols": [{"name": "SSH", "names": ["x@y.example", "x@y.example"]}]}`, "twice"},
		{"a name that signs a tool", `{"tools": [{"name": "a", ` + ok + `}], "protocols": [{"name": "SSH", "names": ["a@b.example"]}]}`, "signs a tool"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decode([]byte(tt.doc))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("decode(%s) = %v, want an error with %q", tt.doc, err, tt.want)
			}
		})
	}
}

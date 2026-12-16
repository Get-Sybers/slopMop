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
		{"no addresses", `{"tools": [{"name": "a", "addresses": []}]}`, "has no addresses"},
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

// Package tooling names the known attack tooling and grey tooling by the
// addresses that sign their files and by the user agents they send, and
// holds the names a protocol writes as addresses; no I/O.
package tooling

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

//go:embed tools.json
var raw []byte

var (
	// address is the shape of an address in lower case, the shape the Email indicator finds.
	address  = regexp.MustCompile(`^[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9-]+\.)+[a-z]{2,24}$`)
	software = regexp.MustCompile(`^S\d{4}$`)
)

type toolEntry struct {
	Name      string   `json:"name"`
	Software  string   `json:"software,omitempty"`
	Grey      bool     `json:"grey,omitempty"`
	Command   string   `json:"command,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Agents    []string `json:"agents,omitempty"`
}

type protocolEntry struct {
	Name  string   `json:"name"`
	Names []string `json:"names"`
}

// Tool is one known tool.
type Tool struct {
	Name string
	// Software is the identifier ATT&CK gives the tool among its software, where it lists it.
	Software string
	// Grey marks software made for administrators and users that attackers use too.
	Grey bool
	// Command is the name tactics.json files the tool under, where it files it.
	Command string
	// Addresses sign the files of the tool, in lower case.
	Addresses []string
	// Agents are texts in lower case, each of which a user agent the tool
	// sends by default holds.
	Agents []string
}

// Table holds the known tools and the names that read as addresses.
type Table struct {
	tools []Tool
	// signs gives each address the tools it signs, by their place in tools.
	signs map[string][]int
	named map[string]bool
}

// Load decodes and validates the embedded table.
func Load() (Table, error) {
	return decode(raw)
}

func decode(data []byte) (Table, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc struct {
		Tools     []toolEntry     `json:"tools"`
		Protocols []protocolEntry `json:"protocols"`
	}
	if err := dec.Decode(&doc); err != nil {
		return Table{}, fmt.Errorf("tools.json: %w", err)
	}
	if dec.More() {
		return Table{}, errors.New("tools.json: trailing data")
	}
	if len(doc.Tools) == 0 {
		return Table{}, errors.New("tools.json: no tools")
	}
	t := Table{signs: map[string][]int{}, named: map[string]bool{}}
	names, ids, commands, agents := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, e := range doc.Tools {
		if err := checkTool(e, names, ids, commands); err != nil {
			return Table{}, err
		}
		if err := checkAgents(e, agents); err != nil {
			return Table{}, err
		}
		for _, a := range e.Addresses {
			t.signs[a] = append(t.signs[a], i)
		}
		t.tools = append(t.tools, Tool{
			Name: e.Name, Software: e.Software, Grey: e.Grey, Command: e.Command,
			Addresses: slices.Clone(e.Addresses), Agents: slices.Clone(e.Agents),
		})
	}
	protocols := map[string]bool{}
	for _, p := range doc.Protocols {
		if p.Name == "" || protocols[p.Name] || len(p.Names) == 0 {
			return Table{}, fmt.Errorf("tools.json: the protocol %q is unnamed, listed twice or has no names", p.Name)
		}
		protocols[p.Name] = true
		for _, n := range p.Names {
			switch {
			case !address.MatchString(n):
				return Table{}, fmt.Errorf("tools.json: %s names %q, which is no address in lower case", p.Name, n)
			case t.named[n]:
				return Table{}, fmt.Errorf("tools.json: %s names %q twice", p.Name, n)
			case t.signs[n] != nil:
				return Table{}, fmt.Errorf("tools.json: %s names %q, which signs a tool", p.Name, n)
			}
			t.named[n] = true
		}
	}
	return t, nil
}

// checkTool validates one tool against those before it.
func checkTool(e toolEntry, names, ids, commands map[string]bool) error {
	key := strings.ToLower(e.Name)
	if e.Name == "" || names[key] {
		return fmt.Errorf("tools.json: the tool name %q is empty or used twice", e.Name)
	}
	names[key] = true
	if e.Software != "" {
		if !software.MatchString(e.Software) || ids[e.Software] {
			return fmt.Errorf("tools.json: %s gives the software %q, which is no ATT&CK identifier or is given twice", e.Name, e.Software)
		}
		ids[e.Software] = true
	}
	if e.Command != "" {
		if e.Command != strings.ToLower(e.Command) || strings.TrimSpace(e.Command) != e.Command || commands[e.Command] {
			return fmt.Errorf("tools.json: %s gives the command %q, which is not in lower case or is given twice", e.Name, e.Command)
		}
		commands[e.Command] = true
	}
	if len(e.Addresses)+len(e.Agents) == 0 {
		return fmt.Errorf("tools.json: %s has no addresses and no agents: one of the two names a tool", e.Name)
	}
	for j, a := range e.Addresses {
		if !address.MatchString(a) || slices.Contains(e.Addresses[:j], a) {
			return fmt.Errorf("tools.json: %s gives %q, which is no address in lower case or is given twice", e.Name, a)
		}
	}
	return nil
}

// maxAgent is the longest text of a user agent the table holds.
const maxAgent = 64

// checkAgents validates the texts of the user agents of a tool: each in
// lower case, on one line, given once in the table.
func checkAgents(e toolEntry, seen map[string]bool) error {
	for _, a := range e.Agents {
		if a == "" || len(a) > maxAgent || a != strings.ToLower(a) || strings.TrimSpace(a) != a || strings.IndexFunc(a, unicode.IsControl) >= 0 || seen[a] {
			return fmt.Errorf("tools.json: %s gives the agent %q, which is empty, too long, not in lower case, holds a control character or is given twice", e.Name, a)
		}
		seen[a] = true
	}
	return nil
}

// OfAgent returns the tools a user agent shows, in the order of the table:
// those one of whose agents it holds, whatever its case.
func (t Table) OfAgent(agent string) []Tool {
	if agent == "" {
		return nil
	}
	lower := strings.ToLower(agent)
	var tools []Tool
	for _, tool := range t.tools {
		if slices.ContainsFunc(tool.Agents, func(a string) bool { return strings.Contains(lower, a) }) {
			tools = append(tools, tool)
		}
	}
	return tools
}

// Tools returns every tool, in the order of the table.
func (t Table) Tools() []Tool {
	return slices.Clone(t.tools)
}

// Addresses returns every address that signs a tool, sorted.
func (t Table) Addresses() []string {
	out := make([]string, 0, len(t.signs))
	for a := range t.signs {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

// Signs reports whether an address signs a known tool, whatever its case.
func (t Table) Signs(address string) bool {
	return t.signs[strings.ToLower(address)] != nil
}

// Named reports whether a protocol writes an address as the name of what it
// does, whatever its case: such a name is no address.
func (t Table) Named(address string) bool {
	return t.named[strings.ToLower(address)]
}

// Of returns the tools the addresses a file holds show, in the order of the table.
// An address two tools share names the one that carries more of the addresses,
// then the one the file names, by names; both when neither tells them apart.
func (t Table) Of(addresses []string, names func(tool string) bool) []Tool {
	held := map[string]bool{}
	for _, a := range addresses {
		if a = strings.ToLower(a); t.signs[a] != nil {
			held[a] = true
		}
	}
	shown := map[int]bool{}
	for a := range held {
		best, top := 0, []int(nil)
		for _, i := range t.signs[a] {
			n := 0
			for _, other := range t.tools[i].Addresses {
				if held[other] {
					n++
				}
			}
			switch {
			case n > best:
				best, top = n, []int{i}
			case n == best:
				top = append(top, i)
			}
		}
		if named := slices.DeleteFunc(slices.Clone(top), func(i int) bool { return names == nil || !names(t.tools[i].Name) }); len(named) > 0 {
			top = named
		}
		for _, i := range top {
			shown[i] = true
		}
	}
	var tools []Tool
	for i, tool := range t.tools {
		if shown[i] {
			tools = append(tools, tool)
		}
	}
	return tools
}

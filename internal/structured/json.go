package structured

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// maxDepth is how many lists and objects deep a JSON text is read, as
// encoding/json bounds it; a deeper one is read as plain text.
const maxDepth = 10000

// Node is one value of a JSON text and where it ends there. Value is a string,
// a json.Number, a bool, nil, a []Node for a list or a []Member for an object.
type Node struct {
	Value any
	End   int
}

// Member is one member of an object.
type Member struct {
	Name string
	Node
}

// Documents calls visit with each document of a JSON text, so JSON Lines is
// read whole. The members of an object are sorted by name, and a name that
// stands twice is there twice: a map would keep the last alone, and hide the other.
func Documents(text string, visit func(Node)) error {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	for {
		doc, err := node(dec, 0)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("json: %w", err)
		}
		visit(doc)
	}
}

func node(dec *json.Decoder, depth int) (Node, error) {
	token, err := dec.Token()
	if err != nil {
		return Node{}, err
	}
	open, nested := token.(json.Delim)
	if !nested {
		return Node{Value: token, End: int(dec.InputOffset())}, nil
	}
	if depth == maxDepth {
		return Node{}, errors.New("lists and objects stand too deep in one another")
	}
	var list []Node
	var members []Member
	for dec.More() {
		var name string
		if open == '{' {
			token, err = dec.Token()
			if err != nil {
				return Node{}, whole(err)
			}
			name, _ = token.(string)
		}
		var item Node
		if item, err = node(dec, depth+1); err != nil {
			return Node{}, whole(err)
		}
		if open == '{' {
			members = append(members, Member{Name: name, Node: item})
		} else {
			list = append(list, item)
		}
	}
	if _, err = dec.Token(); err != nil {
		return Node{}, whole(err)
	}
	end := int(dec.InputOffset())
	if open == '[' {
		return Node{Value: list, End: end}, nil
	}
	slices.SortStableFunc(members, func(a, b Member) int { return strings.Compare(a.Name, b.Name) })
	return Node{Value: members, End: end}, nil
}

// whole says of a text that ends inside a document that it is cut short, and
// not that its documents are read.
func whole(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (t Table) extractJSON(text string) (Report, error) {
	var r Report
	if err := Documents(text, func(doc Node) { t.walkJSON(doc, false, &r) }); err != nil {
		return Report{}, err
	}
	return r, nil
}

// walkJSON visits keys in byte order so the report is deterministic. A key
// is a value too: reports key maps by address or hash.
func (t Table) walkJSON(n Node, command bool, r *Report) {
	switch x := n.Value.(type) {
	case string:
		r.addValue(x)
		if command {
			r.addCommand(x)
		}
	case []Node:
		for _, item := range x {
			t.walkJSON(item, false, r)
		}
		if command {
			for _, c := range listCommands(x) {
				r.addCommand(c)
			}
		}
	case []Member:
		for _, m := range x {
			r.addValue(m.Name)
			t.walkJSON(m.Node, t.commandFields[normalise(m.Name)], r)
		}
	}
}

// listCommands reads the strings of a list under a command field. A list
// whose items hold no space is one argument vector; otherwise each item is
// a command line.
func listCommands(items []Node) []string {
	var words []string
	spaced := false
	for _, item := range items {
		s, ok := item.Value.(string)
		if !ok {
			continue
		}
		words = append(words, s)
		spaced = spaced || strings.ContainsAny(strings.TrimSpace(s), " \t\n")
	}
	if spaced || len(words) == 0 {
		return words
	}
	return []string{strings.Join(words, " ")}
}

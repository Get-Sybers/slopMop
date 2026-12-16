package vars

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
)

//go:embed fields.json
var rawFields []byte

// groupName is the group of a pattern that holds the name of a field.
const groupName = "name"

// maxFields is the most fields of one text that are named.
const maxFields = 64

// Fields holds how a script reads a field of the query of a request by its
// name, in each language the data file gives.
type Fields struct {
	patterns []*regexp.Regexp
}

// LoadFields decodes and validates the embedded patterns.
func LoadFields() (Fields, error) {
	return decodeFields(rawFields)
}

func decodeFields(data []byte) (Fields, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc struct {
		Fields []struct {
			Name    string `json:"name"`
			Pattern string `json:"pattern"`
		} `json:"fields"`
	}
	if err := dec.Decode(&doc); err != nil {
		return Fields{}, fmt.Errorf("fields.json: %w", err)
	}
	if dec.More() {
		return Fields{}, errors.New("fields.json: trailing data")
	}
	if len(doc.Fields) == 0 {
		return Fields{}, errors.New("fields.json: no fields")
	}
	var table Fields
	names := map[string]bool{}
	for _, spec := range doc.Fields {
		if spec.Name == "" || names[spec.Name] {
			return Fields{}, fmt.Errorf("fields.json: the name %q is empty or used twice", spec.Name)
		}
		names[spec.Name] = true
		rx, err := regexp.Compile(spec.Pattern)
		if err != nil {
			return Fields{}, fmt.Errorf("fields.json: %s: %w", spec.Name, err)
		}
		if rx.NumSubexp() != 1 || rx.SubexpIndex(groupName) != 1 {
			return Fields{}, fmt.Errorf("fields.json: %s needs the group %s and no other", spec.Name, groupName)
		}
		table.patterns = append(table.patterns, rx)
	}
	return table, nil
}

// Read returns the names of the fields of a query that a text reads, each
// once, in the order of the patterns and then of the text. Nothing is
// evaluated: a name that is computed is not read.
func (f Fields) Read(text string) []string {
	var names []string
	for _, rx := range f.patterns {
		for at := 0; at < len(text); {
			m := rx.FindStringSubmatchIndex(text[at:])
			if m == nil {
				break
			}
			name := text[at+m[2] : at+m[3]]
			at += max(m[1], 1)
			if slices.Contains(names, name) {
				continue
			}
			if names = append(names, name); len(names) == maxFields {
				return names
			}
		}
	}
	return names
}

package weblog

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

//go:embed reasons.json
var rawReasons []byte

// Reasons holds the reasons by which HTTP.sys says in its error log that it
// answered a request itself: no application read such a request.
type Reasons struct {
	refused map[string]bool
}

// LoadReasons decodes and validates the embedded reasons.
func LoadReasons() (Reasons, error) {
	return decodeReasons(rawReasons)
}

func decodeReasons(data []byte) (Reasons, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc struct {
		Refused []string `json:"refused"`
	}
	if err := dec.Decode(&doc); err != nil {
		return Reasons{}, fmt.Errorf("reasons.json: %w", err)
	}
	if dec.More() {
		return Reasons{}, errors.New("reasons.json: trailing data")
	}
	if len(doc.Refused) == 0 {
		return Reasons{}, errors.New("reasons.json: no reasons")
	}
	t := Reasons{refused: map[string]bool{}}
	for _, reason := range doc.Refused {
		key := strings.ToLower(reason)
		if reason == "" || strings.ContainsAny(reason, " \t") || t.refused[key] {
			return Reasons{}, fmt.Errorf("reasons.json: the reason %q is empty, holds a space or is given twice", reason)
		}
		t.refused[key] = true
	}
	return t, nil
}

// Refused reports a request of the error log that HTTP.sys answered itself,
// by its reason, whatever the case of its letters. A request with another
// reason, as one a worker process abandoned, may have reached an application.
func (t Reasons) Refused(r Request) bool {
	return r.Reason != "" && t.refused[strings.ToLower(r.Reason)]
}

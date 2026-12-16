package command

import (
	"fmt"
	"os"
	"strings"

	"github.com/get-sybers/slopmop/internal/intel"
	"github.com/get-sybers/slopmop/internal/render"
	"github.com/get-sybers/slopmop/internal/trace"
)

func loadIntelFile(path string) (intel.Watchlist, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return intel.Watchlist{}, fmt.Errorf("-intelfile: %w", err)
	}
	return intel.LoadWatchlist(data)
}

// traceRow fills one row. render has no list value, so a list is one text
// cell joined with ", ".
func traceRow(s trace.Step, intent string, columns []render.Column) ([]render.Value, error) {
	list := func(items []string) render.Value {
		return render.Text(strings.Join(items, ", "))
	}
	cells := map[string]render.Value{
		"step":       render.Int(int64(s.Turn)),
		"name":       render.Text(s.File.Path),
		"role":       render.Text(string(s.File.Role)),
		"time":       when(s.File.Time()),
		"intent":     render.NotApplicable(),
		"tools":      render.NotApplicable(),
		"tactics":    render.NotApplicable(),
		"transforms": render.NotApplicable(),
		"activities": render.NotApplicable(),
		"outputs":    render.NotApplicable(),
		"asks":       render.NotApplicable(),
		"asked":      render.NotApplicable(),
		"asked_from": when(s.Requests.First),
		"asked_to":   when(s.Requests.Last),
		"requests":   render.NotApplicable(),
		"indicators": render.NotApplicable(),
		"intel":      render.NotApplicable(),
		"note":       render.NotApplicable(),
	}
	if intent != "" {
		cells["intent"] = render.Text(intent)
	}
	if len(s.Tools) > 0 {
		cells["tools"] = list(s.Tools)
	}
	if len(s.Tactics) > 0 {
		cells["tactics"] = list(s.Tactics)
	}
	if len(s.Transforms) > 0 {
		cells["transforms"] = list(s.Transforms)
	}
	if len(s.Activities) > 0 {
		names := make([]string, len(s.Activities))
		for i, a := range s.Activities {
			names[i] = a.Name
		}
		cells["activities"] = list(names)
	}
	if len(s.Outputs) > 0 {
		cells["outputs"] = list(s.Outputs)
	}
	if len(s.Asks) > 0 {
		cells["asks"] = list(s.Asks)
	}
	if s.Requests.Count > 0 {
		cells["asked"] = render.Int(int64(s.Requests.Count))
		cells["requests"] = render.List(askedItems(s.Requests.Kept))
	}
	if s.Indicators > 0 {
		cells["indicators"] = render.Int(int64(s.Indicators))
	}
	if len(s.IntelHits) > 0 {
		labels := make([]string, len(s.IntelHits))
		for i, h := range s.IntelHits {
			labels[i] = h.Attribution + ": " + h.Value
		}
		cells["intel"] = list(labels)
	}
	if s.File.Note != "" {
		cells["note"] = render.Text(string(s.File.Note))
	}
	return orderCells("trace", cells, columns)
}

// askedItems writes the requests that use a file, each with the time the log
// gives it, where it stands, who sent it and the variables it sets that the
// file reads.
func askedItems(kept []trace.Asked) [][]render.Field {
	items := make([][]render.Field, len(kept))
	for i, a := range kept {
		variables := render.NotApplicable()
		if len(a.Variables) > 0 {
			variables = render.Text(strings.Join(a.Variables, ", "))
		}
		client := render.NotApplicable()
		if a.Client != "" {
			client = render.Text(a.Client)
		}
		items[i] = []render.Field{
			{Key: "time", Value: when(a.At)},
			{Key: "log", Value: render.Text(a.Log)},
			{Key: "line", Value: render.Int(int64(a.Line))},
			{Key: "client", Value: client},
			{Key: "variables", Value: variables},
			{Key: "text", Value: render.Text(a.Text)},
		}
	}
	return items
}

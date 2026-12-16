package command

import (
	"path/filepath"
	"strings"

	"github.com/get-sybers/slopmop/internal/render"
	"github.com/get-sybers/slopmop/internal/trace"
)

// fileRow orders a file's cells by the declared columns, so the declaration
// and the code cannot drift apart unnoticed. The folder is the whole path of
// the input folder; a file of an image has the path its volume gives it.
func fileRow(s trace.Step, folder string, columns []render.Column) ([]render.Value, error) {
	f := s.File
	whole := filepath.Join(folder, filepath.FromSlash(f.Path))
	if f.Origin.Volume != "" {
		whole = f.Origin.Path
	}
	cells := map[string]render.Value{
		"name":      render.Text(f.Path),
		"path":      render.Text(whole),
		"role":      render.Text(string(f.Role)),
		"size":      render.Size(f.Size),
		"lines":     render.NotApplicable(),
		"modified":  render.NotApplicable(),
		"created":   when(f.Created),
		"changed":   when(f.Changed),
		"accessed":  when(f.Accessed),
		"image":     stated(f.Origin.Image),
		"volume":    stated(f.Origin.Volume),
		"record":    stated(f.Origin.Record),
		"sha256":    render.NotApplicable(),
		"name_time": render.NotApplicable(),
		"note":      render.NotApplicable(),
		"known":     render.NotApplicable(),
	}
	if f.Note == "" {
		cells["lines"] = render.Int(int64(f.Lines))
	} else {
		cells["note"] = render.Text(string(f.Note))
	}
	if !f.Modified.IsZero() {
		cells["modified"] = render.Time(f.Modified)
	}
	if f.SHA256 != "" {
		cells["sha256"] = render.Hash(f.SHA256)
	}
	if f.Stamped {
		cells["name_time"] = render.Text(f.Stamp.Text)
	}
	if len(s.Known) > 0 {
		names := make([]string, len(s.Known))
		for i, tool := range s.Known {
			names[i] = tool.Name
		}
		cells["known"] = render.Text(strings.Join(names, ", "))
	}
	return orderCells("file", cells, columns)
}

// stated writes a text, or that there is none.
func stated(text string) render.Value {
	if text == "" {
		return render.NotApplicable()
	}
	return render.Text(text)
}

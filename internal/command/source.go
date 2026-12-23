package command

import (
	"fmt"
	"path/filepath"

	"github.com/get-sybers/slopmop/internal/cli"
	"github.com/get-sybers/slopmop/internal/inventory"
)

// source is what a run reads: a folder of this system, or the folders of an
// image that a pattern names. An image is the evidence, as a folder is.
type source struct {
	image, folder string
}

// readSource reads -inputdir and -m. With an image, the folder is a pattern
// of the folders in its volumes.
func readSource(a *cli.Args) (source, error) {
	from := source{image: a.Options[imageOption], folder: a.Options[inputDir]}
	if from.image == "" {
		return from, nil
	}
	if err := inventory.CheckPattern(from.folder); err != nil {
		return source{}, cli.Usagef("-%s names no folders of an image: %v", inputDir, err)
	}
	return from, nil
}

// String names the source as the report does.
func (s source) String() string {
	if s.image == "" {
		return s.folder
	}
	return s.image + " " + s.folder
}

// evidence is what is never written to: the image, or the folder.
func (s source) evidence() string {
	if s.image != "" {
		return s.image
	}
	return s.folder
}

// whole is the whole path of the folder on this system; a folder of an image has none.
func (s source) whole() (string, error) {
	if s.image != "" {
		return "", nil
	}
	whole, err := filepath.Abs(s.folder)
	if err != nil {
		return "", fmt.Errorf("input folder: %w", err)
	}
	return whole, nil
}

// above is the folder whose last parts count as part of each path; the path
// of a file of an image is whole already.
func (s source) above() string {
	if s.image != "" {
		return ""
	}
	return s.folder
}

// open lists what the source holds, ready to be read one file at a time.
func (s source) open(scope inventory.Scope) (*inventory.Source, error) {
	if s.image != "" {
		return scope.OpenImage(s.image, s.folder)
	}
	return scope.Open(s.folder)
}

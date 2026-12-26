package inventory

import (
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/get-sybers/slopmop/internal/evidence"
	"github.com/get-sybers/slopmop/internal/volume"
)

// ErrNotImage says a file does not read as a disk image or a collection.
var ErrNotImage = errors.New("not an image")

// everyLevel is the part of a pattern that stands for any number of folders.
const everyLevel = "**"

// noFileSystem is why a volume that holds no known file system is not read.
const noFileSystem = "no file system is recognised"

// Volume is a volume of an image and what a read made of it.
type Volume struct {
	// Name is its place in the stack of the image, and Type its file system.
	Name, Type string
	Note       string
	// Folders is how many folders of it the pattern named.
	Folders int
	// Problem is why it was not read. Failed marks a file system that is
	// recognised and cannot be read, which is a failure of the read.
	Problem string
	Failed  bool
	// Lost is how many entries its folders name that cannot be read: a file of
	// them is listed as unreadable, and a folder of them is among the skipped.
	Lost int
}

// CheckPattern reports a pattern of folders that cannot be read as one.
func CheckPattern(pattern string) error {
	_, pattern = named(nil, pattern)
	for _, part := range parts(pattern) {
		if _, err := path.Match(strings.ToLower(part), ""); err != nil {
			return fmt.Errorf("%q: %w", part, err)
		}
	}
	return nil
}

// parts gives the folders a pattern names, one below the other. Either
// slash separates them, and the pattern begins at the root of a volume.
func parts(pattern string) []string {
	clean := path.Clean("/" + strings.ReplaceAll(pattern, `\`, "/"))
	out := strings.FieldsFunc(clean, func(r rune) bool { return r == '/' })
	// A folder is read with all below it, so the last part need not say so.
	for len(out) > 0 && out[len(out)-1] == everyLevel {
		out = out[:len(out)-1]
	}
	return out
}

// ReadImage reads the folders of an image that a pattern names, in every
// volume that holds one, with the decoded text of every readable file, all
// held at once. A file outside the scope is not opened.
func (s Scope) ReadImage(image, pattern string) (Result, error) {
	src, err := s.OpenImage(image, pattern)
	if err != nil {
		return Result{}, err
	}
	defer src.Close()
	return src.all(), nil
}

// OpenImage opens an image and lists the files of the folders a pattern
// names, in every volume that holds one. A pattern that begins with the name
// of a volume and a colon is of that volume alone. It reads no file.
func (s Scope) OpenImage(image, pattern string) (*Source, error) {
	img, err := volume.Open(image)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotImage, err)
	}
	whole, err := filepath.Abs(image)
	if err != nil {
		whole = image
	}
	r, err := newReader(maxTextBytes, s)
	if err != nil {
		img.Close()
		return nil, err
	}
	only, pattern := named(img.Volumes(), pattern)
	var volumes []Volume
	var held [][]string
	var sources []*source
	for _, v := range img.Volumes() {
		out := Volume{Name: v.Name, Type: v.Type, Note: v.Note}
		src := &source{tree: volumeTree{v}}
		var folders []string
		switch {
		case only != "" && v.Name != only:
			out.Problem = "not the volume named"
		case v.Type == "":
			out.Problem = noFileSystem
		case !v.Readable():
			out.Problem, out.Failed = v.Err.Error(), true
		default:
			if folders, err = matched(src.tree, parts(pattern)); err != nil {
				out.Problem, out.Failed = err.Error(), true
			}
		}
		out.Folders = len(folders)
		volumes, held, sources = append(volumes, out), append(held, folders), append(sources, src)
	}
	holding := 0
	for _, v := range volumes {
		if v.Folders > 0 {
			holding++
		}
	}
	if holding == 0 {
		img.Close()
		return nil, fmt.Errorf("%w: no volume of the image holds %s (volumes: %s)", ErrNotFolder, "/"+strings.Join(parts(pattern), "/"), Describe(volumes))
	}
	for i, src := range sources {
		name := volumes[i].Name
		// One volume gives its paths as they are; several are told apart by their names.
		prefix := ""
		if holding > 1 {
			prefix = name + "/"
		}
		src.shown = func(at string) string { return prefix + strings.TrimPrefix(at, "/") }
		src.origin = func(at string) evidence.Origin { return evidence.Origin{Image: whole, Volume: name, Path: at} }
		r.walk(src, held[i]...)
		volumes[i].Lost = src.lost
	}
	return s.source(r, img.Close, volumes), nil
}

// named splits the name of a volume from the front of a pattern, where the
// image holds a volume of that name. The letter of a drive there names no
// volume of an image and is left out.
func named(volumes []*volume.Volume, pattern string) (name, rest string) {
	before, after, found := strings.Cut(pattern, ":")
	switch {
	case found && slices.ContainsFunc(volumes, func(v *volume.Volume) bool { return v.Name == before }):
		return before, after
	case found && isDrive(before):
		return "", after
	}
	return "", pattern
}

func isDrive(text string) bool {
	return len(text) == 1 && (text[0]|0x20 >= 'a' && text[0]|0x20 <= 'z')
}

// Describe names each volume with its file system, and says of one that was
// not read why.
func Describe(volumes []Volume) string {
	out := make([]string, len(volumes))
	for i, v := range volumes {
		out[i] = v.Name
		if v.Type != "" {
			out[i] += " " + v.Type
		}
		switch {
		case v.Problem != "":
			out[i] += " not read: " + v.Problem
		case v.Folders == 0:
			out[i] += " without the folder"
		case v.Note != "":
			out[i] += " (" + v.Note + ")"
		}
		if v.Lost > 0 {
			out[i] += " with " + strconv.Itoa(v.Lost) + " of its entries not read"
		}
	}
	return strings.Join(out, ", ")
}

// matched lists the folders of a tree that the parts of a pattern name,
// without regard to case. A part may hold the wildcards of path.Match, and a
// part of two stars stands for any number of folders, MaxDepth at most.
func matched(t tree, pattern []string) ([]string, error) {
	if listed, err := t.list("/"); err != nil && len(listed) == 0 {
		return nil, err
	}
	type folder struct {
		at, id string
		rest   []string
		level  int
	}
	// A folder of a crafted or a damaged volume may list one above it, so each
	// is searched once for the same rest of the pattern, the nearest first.
	type state struct {
		id   string
		left int
	}
	seen := map[state]bool{}
	var out []string
	next := []folder{{at: "/", id: t.id("/"), rest: pattern}}
	for ; len(next) > 0; next = next[1:] {
		f := next[0]
		for {
			at := state{f.id, len(f.rest)}
			if f.id != "" && seen[at] {
				break
			}
			seen[at] = true
			if len(f.rest) == 0 {
				out = append(out, f.at)
				break
			}
			part, every := strings.ToLower(f.rest[0]), f.rest[0] == everyLevel
			if f.level < MaxDepth {
				// A folder that cannot be listed holds nothing the pattern names.
				entries, _ := t.list(f.at)
				for _, e := range entries {
					name := strings.ToLower(e.name)
					switch ok, _ := path.Match(part, name); {
					case !e.dir:
					case every:
						next = append(next, folder{path.Join(f.at, e.name), e.id, f.rest, f.level + 1})
					case ok || name == part:
						next = append(next, folder{path.Join(f.at, e.name), e.id, f.rest[1:], f.level + 1})
					}
				}
			}
			if !every {
				break
			}
			// Two stars stand for no folder at all as well.
			f.rest = f.rest[1:]
		}
	}
	return outermost(out), nil
}

// outermost leaves out a folder that lies in another of the list, since a
// folder is read with all below it.
func outermost(folders []string) []string {
	slices.Sort(folders)
	folders = slices.Compact(folders)
	var out []string
	for _, f := range folders {
		inside := slices.ContainsFunc(out, func(above string) bool {
			return above == "/" || strings.HasPrefix(f, above+"/")
		})
		if !inside {
			out = append(out, f)
		}
	}
	return out
}

// volumeTree is a volume of an image.
type volumeTree struct{ v *volume.Volume }

func (t volumeTree) list(dir string) ([]node, error) {
	entries, err := t.v.List(dir)
	out := make([]node, 0, len(entries))
	seen := map[string]bool{}
	for _, e := range entries {
		// A name is one part of a path and stands once, whatever the image says.
		if e.Name == "" || e.Name == "." || e.Name == ".." || strings.Contains(e.Name, "/") || seen[e.Name] {
			continue
		}
		seen[e.Name] = true
		n := node{name: e.Name, regular: e.Regular, dir: e.Dir, lost: e.Lost, info: func() facts {
			return facts{modified: e.Modified, created: e.Created, changed: e.Changed, accessed: e.Accessed, record: e.Record}
		}}
		if e.Dir {
			n.id = e.Record
		}
		out = append(out, n)
	}
	return out, err
}

// id names a folder by its record, which is one whatever name leads to it.
func (t volumeTree) id(dir string) string {
	e, err := t.v.Stat(dir)
	if err != nil {
		return ""
	}
	return e.Record
}

func (t volumeTree) open(at string, listed node) (io.ReadCloser, facts, error) {
	h, err := t.v.Open(at)
	return h, listed.info(), err
}

// Package inventory reads the input directory into file records.
package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/get-sybers/slopmop/internal/evidence"
	"github.com/get-sybers/slopmop/internal/nametime"
	"github.com/get-sybers/slopmop/internal/parallel"
)

var ErrNotFolder = errors.New("not a folder")

const maxTextBytes = 64 << 20

// MaxDepth is how many levels of sub-folder a recursive read walks.
const MaxDepth = 16

// Result holds what a read found.
type Result struct {
	Files []evidence.File
	Texts map[string]string // path → decoded text; absent for binary/oversize/unreadable
	// Skipped holds the sub-folders a recursive read did not walk: below the depth or unreadable.
	Skipped []string
	// Outside is how many files were not read: their time is not in the scope.
	Outside int
	// Volumes holds the volumes of an image that was read, in the order of its stack.
	Volumes []Volume
}

// Scope says how much of a folder is read.
type Scope struct {
	// Depth is how many levels of sub-folder are walked.
	Depth int
	// From and Until bound the time of the files that are read, as
	// evidence.File.Within counts it; a zero time leaves that side open.
	From, Until time.Time
	// Dated reports whether a file holds entries that each carry a time of
	// their own, as a web-server log does. Such a file is read whatever its
	// own time: the bounds are counted on its entries. It may be nil.
	Dated func(f evidence.File, text string) bool
	// Watch, when set, is told of each file as it is read.
	Watch Watch
	// Addresses are looked for in the bytes of a file whose text is not
	// read, whatever their case; evidence.File.Addresses holds those found.
	Addresses []string
	// Marks are looked for, as UTF-16 little-endian, in the bytes of a binary
	// of maxMarked bytes or fewer; evidence.File.Strings holds the strings
	// of the file that hold one.
	Marks []string
}

// Read lists the regular files in folder, sorted by path, walking depth levels
// of sub-folder. It opens everything read-only through a root, so nothing
// outside the folder is reachable.
func Read(folder string, depth int) (Result, error) {
	return readAll(folder, maxTextBytes, Scope{Depth: depth}, false)
}

// ReadAll is Read plus the decoded text of every readable file.
func ReadAll(folder string, depth int) (Result, error) {
	return Scope{Depth: depth}.ReadAll(folder)
}

// Watch is told the path of a file as its reading begins, and returns what
// is called when the reading is done.
type Watch func(path string) (done func())

// ReadAll reads the files of folder that are in the scope, with the decoded
// text of every readable one. A file outside the scope is not opened.
func (s Scope) ReadAll(folder string) (Result, error) {
	return readAll(folder, maxTextBytes, s, true)
}

func readAll(folder string, limit int64, scope Scope, keepText bool) (Result, error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrNotFolder, err)
	}
	defer root.Close()
	r, err := newReader(limit, scope)
	if err != nil {
		return Result{}, err
	}
	if err := r.walk(&source{tree: folderTree{root: root}, shown: func(at string) string { return at }}, ".", 0); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrNotFolder, err)
	}
	return r.read(scope, keepText), nil
}

func newReader(limit int64, scope Scope) (*reader, error) {
	roles, err := LoadRoles()
	if err != nil {
		return nil, err
	}
	return &reader{
		limit: limit, depth: scope.Depth, roles: newClassifier(roles),
		addresses: indexAddresses(scope.Addresses), marks: wideMarks(scope.Marks),
	}, nil
}

// read reads the files the walk listed that are in the scope.
func (r *reader) read(scope Scope, keepText bool) Result {
	outside := r.keep(scope)
	// Each file is read on its own goroutine, into its own slot; the order of
	// the result is that of the path, not of when a read finished.
	reads := make([]read, len(r.found))
	parallel.Each(len(r.found), func(i int) {
		if scope.Watch != nil {
			defer scope.Watch(r.found[i].path)()
		}
		at := r.found[i]
		// A file whose time is outside the scope is read only where its entries are dated.
		if at.late && !r.headed(at, scope.Dated) {
			reads[i].outside = true
			return
		}
		reads[i].file, reads[i].text = r.fileWithText(at)
		if at.late && !scope.Dated(reads[i].file, reads[i].text) {
			reads[i] = read{outside: true}
		}
	})
	within := reads[:0]
	for _, one := range reads {
		if one.outside {
			outside++
			continue
		}
		within = append(within, one)
	}
	reads = within
	res := Result{Files: make([]evidence.File, len(reads)), Skipped: r.skipped, Outside: outside}
	if keepText {
		res.Texts = make(map[string]string, len(reads))
	}
	for i := range reads {
		res.Files[i] = reads[i].file
		if res.Texts != nil && reads[i].text != "" {
			res.Texts[reads[i].file.Path] = reads[i].text
		}
	}
	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Path < res.Files[j].Path })
	sort.Strings(res.Skipped)
	return res
}

type reader struct {
	limit     int64
	depth     int
	roles     classifier
	addresses addresses
	// marks are the texts looked for in a binary, as UTF-16 little-endian.
	marks   [][]byte
	found   []found
	skipped []string
}

// tree is a folder of evidence and all below it: a folder of this system,
// or a folder of a volume of an image. It is only ever read.
type tree interface {
	list(dir string) ([]node, error)
	// open opens the file that list gave as listed.
	open(at string, listed node) (io.ReadCloser, facts, error)
}

// node is an entry of a folder, and what is known of it before it is opened.
type node struct {
	name         string
	regular, dir bool
	// id names a folder that a tree can list under two names; empty where none can.
	id string
	// lost marks an entry that its folder names and that cannot itself be read.
	lost bool
	info func() facts
}

// facts are what a file system says of a file.
type facts struct {
	modified, created, changed, accessed time.Time
	record                               string
}

// source is a tree that is read and how its files are known.
type source struct {
	tree tree
	// shown gives the path a file is known by from its path in the tree.
	shown func(at string) string
	// origin says where a file of an image lies in it; a folder has none.
	origin func(at string) evidence.Origin
	// walked holds the folders already read, for a tree that names any twice.
	walked map[string]bool
	// lost counts the entries the walk met that their folders name and that cannot be read.
	lost int
}

// folderTree is a folder of this system, opened as a root.
type folderTree struct{ root *os.Root }

func (t folderTree) list(dir string) ([]node, error) {
	h, err := t.root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	entries, err := h.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	out := make([]node, len(entries))
	for i, e := range entries {
		out[i] = node{name: e.Name(), regular: e.Type().IsRegular(), dir: e.IsDir(), info: func() facts {
			if info, err := e.Info(); err == nil {
				return facts{modified: info.ModTime().UTC()}
			}
			return facts{}
		}}
	}
	return out, nil
}

func (t folderTree) open(at string, _ node) (io.ReadCloser, facts, error) {
	h, err := t.root.Open(at)
	if err != nil {
		return nil, facts{}, err
	}
	info, err := h.Stat()
	if err != nil || !info.Mode().IsRegular() {
		h.Close()
		return nil, facts{}, errors.Join(errNotRegular, err)
	}
	return h, facts{modified: info.ModTime().UTC(), created: created(h, info)}, nil
}

var errNotRegular = errors.New("not a regular file")

// found is a regular file the walk listed, read in the second pass.
type found struct {
	src *source
	// at is the path in the tree, and path the one the file is known by.
	at, path, name string
	node           node
	// late says that the time of the file is outside the scope, and that
	// the file is read only where its entries are dated one by one.
	late bool
}

// placed gives a file the times and the origin that say when it is placed.
func (f found) placed(file *evidence.File, known facts) {
	file.Modified, file.Created, file.Changed, file.Accessed = known.modified, known.created, known.changed, known.accessed
	if f.src.origin != nil {
		file.Origin = f.src.origin(f.at)
		file.Origin.Record = known.record
	}
}

// keep drops the files whose time is not in the scope, before any is
// opened, and returns how many it dropped. The time is the one the file is
// placed at once read, by evidence.File.Time.
func (r *reader) keep(scope Scope) (outside int) {
	if scope.From.IsZero() && scope.Until.IsZero() {
		return 0
	}
	kept := r.found[:0]
	for _, f := range r.found {
		file := evidence.File{}
		if file.Stamp, file.Stamped = nametime.Read(f.name); !file.Stamped {
			f.placed(&file, f.node.info())
		}
		switch {
		case file.Within(scope.From, scope.Until):
			kept = append(kept, f)
		case scope.Dated != nil:
			f.late = true
			kept = append(kept, f)
		default:
			outside++
		}
	}
	r.found = kept
	return outside
}

// headBytes is how much of a file outside the scope is read to see whether
// its entries are dated.
const headBytes = 64 << 10

// headed reads the first bytes of a file and reports whether they are those
// of a file with dated entries. It hashes nothing and keeps nothing.
func (r *reader) headed(at found, dated func(evidence.File, string) bool) bool {
	h, _, err := at.src.tree.open(at.at, at.node)
	if err != nil {
		return false
	}
	// The handle was only read, so its close has no error to act on.
	defer func() { _ = h.Close() }()
	head, err := io.ReadAll(io.LimitReader(h, headBytes+1))
	if err != nil {
		return false
	}
	cut := len(head) > headBytes
	text, ok := decode(head[:min(len(head), headBytes)])
	if !ok {
		return false
	}
	// A head that is not the whole file ends inside a line: whole lines alone are judged.
	if cut {
		end := strings.LastIndexByte(text, '\n')
		if end < 0 {
			return false
		}
		text = text[:end+1]
	}
	f := evidence.File{Path: at.path, Name: at.name, Role: r.roles.byName(at.name)}
	if f.Role == evidence.Other {
		f.Role = r.roles.byText(text)
	}
	return dated(f, text)
}

// read is one file's record and its text; outside says that the file is not
// in the scope and is not read.
type read struct {
	file    evidence.File
	text    string
	outside bool
}

// walk lists one folder, level folders below the one named, collecting the
// regular files to read. A symbolic link is never a folder here, so the walk
// cannot loop or follow one.
func (r *reader) walk(src *source, dir string, level int) error {
	entries, err := src.tree.list(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		at := path.Join(dir, e.name)
		if e.lost {
			src.lost++
		}
		switch {
		case e.regular:
			r.found = append(r.found, found{src: src, at: at, path: src.shown(at), name: e.name, node: e})
		case e.dir && r.depth > 0 && !src.again(e.id):
			if level == r.depth || r.walk(src, at, level+1) != nil {
				r.skipped = append(r.skipped, src.shown(at))
			}
		}
	}
	return nil
}

// again reports a folder that was walked before, and notes one that was not.
func (s *source) again(id string) bool {
	if id == "" {
		return false
	}
	if s.walked[id] {
		return true
	}
	if s.walked == nil {
		s.walked = map[string]bool{}
	}
	s.walked[id] = true
	return false
}

func (r *reader) fileWithText(at found) (evidence.File, string) {
	f := evidence.File{Path: at.path, Name: at.name, Role: r.roles.byName(at.name), Note: evidence.Unreadable}
	f.Stamp, f.Stamped = nametime.Read(at.name)
	// What an image lists of a file stands whether or not the file can be read.
	if at.src.origin != nil {
		at.placed(&f, at.node.info())
	}
	h, known, err := at.src.tree.open(at.at, at.node)
	if err != nil {
		return f, ""
	}
	// The handle was only read, so its close has no error to act on.
	defer func() { _ = h.Close() }()
	at.placed(&f, known)
	sum := sha256.New()
	kept := &capped{limit: r.limit}
	look := r.addresses.scan()
	size, err := io.Copy(io.MultiWriter(sum, kept, look), h)
	f.Size = size
	if err != nil {
		return f, ""
	}
	f.SHA256 = hex.EncodeToString(sum.Sum(nil))
	if kept.over {
		f.Note, f.Addresses = evidence.Oversize, look.held()
		return f, ""
	}
	text, ok := decode(kept.data)
	if !ok {
		f.Note, f.Addresses = evidence.Binary, look.held()
		f.Strings = wideStrings(kept.data, r.marks)
		return f, ""
	}
	f.Note = ""
	f.Lines = countLines(text)
	if f.Role == evidence.Other {
		f.Role = r.roles.byText(text)
	}
	return f, text
}

// capped keeps what is written until the limit is passed, then keeps nothing.
type capped struct {
	limit int64
	data  []byte
	over  bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.over {
		return len(p), nil
	}
	if int64(len(c.data))+int64(len(p)) > c.limit {
		c.over, c.data = true, nil
		return len(p), nil
	}
	c.data = append(c.data, p...)
	return len(p), nil
}

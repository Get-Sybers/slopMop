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
	"sync"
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
	// Texts is the decoded text of each file by its path, where the read held
	// every text: ReadAll and ReadImage. A binary, oversize or unreadable file has none.
	Texts map[string]string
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
	// Keep is how many bytes of text a source holds for a later Source.Text,
	// the texts last read first; with none, every later read opens the file.
	Keep int64
}

// Read lists the regular files in folder, sorted by path, walking depth levels
// of sub-folder. It opens everything read-only through a root, so nothing
// outside the folder is reachable.
func Read(folder string, depth int) (Result, error) {
	src, err := Scope{Depth: depth}.Open(folder)
	if err != nil {
		return Result{}, err
	}
	defer src.Close()
	return src.Each(nil), nil
}

// ReadAll is Read plus the decoded text of every readable file.
func ReadAll(folder string, depth int) (Result, error) {
	return Scope{Depth: depth}.ReadAll(folder)
}

// Watch is told the path of a file as its reading begins, and returns what
// is called when the reading is done.
type Watch func(path string) (done func())

// ReadAll reads the files of folder that are in the scope, with the decoded
// text of every readable one, all held at once. A file outside the scope is
// not opened.
func (s Scope) ReadAll(folder string) (Result, error) {
	src, err := s.Open(folder)
	if err != nil {
		return Result{}, err
	}
	defer src.Close()
	return src.all(), nil
}

// Source is evidence that is open to be read: the files a walk listed in a
// folder of this system or in the folders of an image. A file is opened when
// it is asked for, and no more of its text is kept than the scope allows.
type Source struct {
	r       *reader
	scope   Scope
	closer  func()
	outside int
	volumes []Volume
	// at is where each file stands among those the walk listed, by its path.
	at   map[string]int
	held texts
}

// Open walks folder and lists its files that are in the scope. It opens
// everything read-only through a root, and reads no file.
func (s Scope) Open(folder string) (*Source, error) {
	return s.open(folder, maxTextBytes)
}

// open is Open with the most bytes of a file that are read as its text.
func (s Scope) open(folder string, limit int64) (*Source, error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotFolder, err)
	}
	r, err := newReader(limit, s)
	if err != nil {
		root.Close()
		return nil, err
	}
	src := &source{tree: folderTree{root: root}, shown: func(at string) string { return at }}
	if _, err := src.tree.list("."); err != nil {
		root.Close()
		return nil, fmt.Errorf("%w: %w", ErrNotFolder, err)
	}
	r.walk(src, ".")
	// The root was only read, so its close has no error to act on.
	return s.source(r, func() { _ = root.Close() }, nil), nil
}

// source is what a walk listed, ready to be read.
func (s Scope) source(r *reader, closer func(), volumes []Volume) *Source {
	src := &Source{r: r, scope: s, closer: closer, volumes: volumes, outside: r.keep(s), held: texts{budget: s.Keep}}
	// A file has its place by its path, whatever order its folder lists it in.
	sort.Slice(r.found, func(i, j int) bool { return r.found[i].path < r.found[j].path })
	src.at = make(map[string]int, len(r.found))
	for i, f := range r.found {
		src.at[f.path] = i
	}
	return src
}

// Close ends the reading; no file is read after it.
func (s *Source) Close() {
	s.closer()
}

// Len is how many files Each reads at most: those the walk listed whose time
// is in the scope, or may be.
func (s *Source) Len() int {
	return len(s.r.found)
}

// all reads every file and holds every text.
func (s *Source) all() Result {
	var held sync.Mutex
	texts := map[string]string{}
	res := s.Each(func(_ int, f evidence.File, text string) {
		if text != "" {
			held.Lock()
			texts[f.Path] = text
			held.Unlock()
		}
	})
	res.Texts = texts
	return res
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

// Each reads the files once, beside one another, and calls visit with the
// place of a file among those listed, from 0 by its path, its record and its
// text, which is empty where the file has none and is not kept past the visit.
func (s *Source) Each(visit func(i int, f evidence.File, text string)) Result {
	r, scope := s.r, s.scope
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
		file, text := r.fileWithText(at)
		if at.late && !scope.Dated(file, text) {
			reads[i].outside = true
			return
		}
		reads[i].file = file
		if visit != nil {
			visit(i, file, text)
		}
		s.held.offer(file.Path, text)
	})
	res := Result{Skipped: r.skipped, Outside: s.outside, Volumes: s.volumes}
	for _, one := range reads {
		if one.outside {
			res.Outside++
			continue
		}
		res.Files = append(res.Files, one.file)
	}
	if res.Files == nil {
		res.Files = []evidence.File{}
	}
	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Path < res.Files[j].Path })
	sort.Strings(res.Skipped)
	return res
}

// Text opens a file again and returns its decoded text, as Each gave it; a
// text the source still holds is not read again. A path Each did not read
// has none.
func (s *Source) Text(path string) string {
	i, listed := s.at[path]
	if !listed {
		return ""
	}
	if text, held := s.held.of(path); held {
		return text
	}
	text := s.r.textOf(s.r.found[i])
	s.held.offer(path, text)
	return text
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
	// id names a folder as the id of its node does; empty where none is known.
	id(dir string) string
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

// id is empty: a folder of this system is listed under one name alone.
func (t folderTree) id(string) string { return "" }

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

// read is one file's record; outside says that the file is not in the scope
// and is not read.
type read struct {
	file    evidence.File
	outside bool
}

// walk collects the regular files of the folders named and of those below them,
// and follows no symbolic link. The nearest folders come first, so one that lies
// too deep by one name is still walked, once, where another leads to it.
func (r *reader) walk(src *source, dirs ...string) {
	type folder struct {
		at    string
		level int
	}
	var next []folder
	for _, dir := range dirs {
		if !src.again(src.tree.id(dir)) {
			next = append(next, folder{at: dir})
		}
	}
	for ; len(next) > 0; next = next[1:] {
		dir := next[0]
		entries, err := src.tree.list(dir.at)
		if err != nil {
			// What could be read of a folder comes beside the error.
			r.skipped = append(r.skipped, src.shown(dir.at))
		}
		for _, e := range entries {
			at := path.Join(dir.at, e.name)
			if e.lost {
				src.lost++
			}
			switch {
			case e.regular:
				r.found = append(r.found, found{src: src, at: at, path: src.shown(at), name: e.name, node: e})
			case !e.dir || r.depth == 0 || src.walked[e.id]:
			case dir.level == r.depth:
				r.skipped = append(r.skipped, src.shown(at))
			case !src.again(e.id):
				next = append(next, folder{at: at, level: dir.level + 1})
			}
		}
	}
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

// textOf reads a file again for its decoded text alone, as fileWithText
// gives it: nothing is hashed, and a file with no text gives none.
func (r *reader) textOf(at found) string {
	h, _, err := at.src.tree.open(at.at, at.node)
	if err != nil {
		return ""
	}
	// The handle was only read, so its close has no error to act on.
	defer func() { _ = h.Close() }()
	kept := &capped{limit: r.limit}
	if _, err := io.Copy(kept, h); err != nil || kept.over {
		return ""
	}
	text, _ := decode(kept.data)
	return text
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

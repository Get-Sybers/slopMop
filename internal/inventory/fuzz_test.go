package inventory

import (
	"bytes"
	"encoding/binary"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/get-sybers/slopmop/internal/evidence"
)

// FuzzDecode: the text of a file is text whatever its bytes are, and is the
// same text in each encoding a byte-order mark names.
func FuzzDecode(f *testing.F) {
	for _, seed := range []string{"", "a\r\nb\n", "\xff\xfea\x00", "\xfe\xff\x00a\x00", "\xff\xfe\x00\x00a\x00\x00\x00", "\xef\xbb\xbfcaf\u00e9", "\U0001f600\u4f60", "a\x00b", "\xff\xfe\x00\xd8", "\r\r\n"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		text, ok := decode(data)
		if !ok {
			if text != "" || bytes.IndexByte(data, 0) < 0 {
				t.Errorf("a file with no NUL is no text, or one that is none gives %q", text)
			}
			return
		}
		if !utf8.ValidString(text) {
			t.Errorf("%q is not valid", text)
		}
		if want := len(slices.Collect(strings.Lines(text))); countLines(text) != want {
			t.Errorf("%d lines, want %d", countLines(text), want)
		}
		// The same characters written in another encoding are the same text.
		if !utf8.Valid(data) || bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) || len(data) > 0 && data[0] == 0 {
			return
		}
		little, big, four := []byte{0xff, 0xfe}, []byte{0xfe, 0xff}, []byte{0xff, 0xfe, 0, 0}
		for _, unit := range utf16.Encode([]rune(string(data))) {
			little, big = binary.LittleEndian.AppendUint16(little, unit), binary.BigEndian.AppendUint16(big, unit)
		}
		four, err := binary.Append(four, binary.LittleEndian, []rune(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		for name, written := range map[string][]byte{"UTF-8": append([]byte("\xef\xbb\xbf"), data...), "UTF-16LE": little, "UTF-16BE": big, "UTF-32LE": four} {
			if got, is := decode(written); !is || got != text {
				t.Errorf("in %s it reads as %q, want %q", name, got, text)
			}
		}
	})
}

// FuzzScan: an address that signs a tool is found wherever the bytes of a
// file hold it, in either encoding, and however the file comes in pieces.
func FuzzScan(f *testing.F) {
	list := []string{"benjamin@gentilkiwi.com", "a@gentilkiwi.com", "x.y@corp.example", "a@corp.example.org"}
	for _, a := range list {
		f.Add([]byte("x"+strings.ToUpper(a)+"y"), 3)
		f.Add(slices.Concat([]byte{1}, wide(a), []byte{0, '@'}), 5)
	}
	f.Add([]byte("a@corp.example.org@a@gentilkiwi.com"), 1)
	index := indexAddresses(list)
	f.Fuzz(func(t *testing.T, data []byte, piece int) {
		if piece < 1 || len(data) > 1<<10 {
			t.Skip()
		}
		var want []string
		lower := bytes.Map(func(r rune) rune {
			if r >= 'A' && r <= 'Z' {
				return r + 'a' - 'A'
			}
			return r
		}, data)
		// Mapping bytes that are no text would change their number.
		if !utf8.Valid(data) {
			lower = bytes.Clone(data)
			for i, c := range data {
				lower[i] = lowerCase(c)
			}
		}
		for _, a := range list {
			if bytes.Contains(lower, []byte(a)) || bytes.Contains(lower, wide(a)) {
				want = append(want, a)
			}
		}
		slices.Sort(want)
		s := index.scan()
		for rest := data; len(rest) > 0; rest = rest[min(piece, len(rest)):] {
			if n, err := s.Write(rest[:min(piece, len(rest))]); err != nil || n != min(piece, len(rest)) {
				t.Fatalf("Write = %d, %v", n, err)
			}
		}
		if got := s.held(); !slices.Equal(got, want) {
			t.Errorf("in pieces of %d bytes %q holds %q, want %q", piece, data, got, want)
		}
	})
}

func lowerCase(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// FuzzWideStrings: each string read from a binary holds a mark and stands in
// the binary, the number and the length of them are bounded, and the path a
// compiled page keeps is read whole from its mark on, whatever is around it.
func FuzzWideStrings(f *testing.F) {
	const mark = ")\u2028"
	f.Add([]byte("MZ\x00\x00"), []byte{0, 0}, "/x.aspx")
	f.Add(blob("first"), blob("second"), "Shell(\u201cver\u201d)")
	f.Add(wide16("a)\u2028"), wide16("\u2028)"), "")
	f.Add([]byte{0x80}, []byte{1}, strings.Repeat("a", 200))
	marks := wideMarks([]string{mark})
	f.Fuzz(func(t *testing.T, before, after []byte, text string) {
		if !utf8.ValidString(text) || len(before)+len(after)+len(text) > 4<<10 {
			t.Skip()
		}
		path := "/:\u201d,1" + mark + text
		data := slices.Concat(before, blob(path), after)
		found := wideStrings(data, marks)
		if again := wideStrings(data, marks); !slices.Equal(found, again) {
			t.Fatal("read twice, and not alike")
		}
		if len(found) > maxStrings {
			t.Errorf("%d strings", len(found))
		}
		whole := false
		for _, s := range found {
			if len(s) > 2*maxWide || !strings.Contains(s, mark) {
				t.Errorf("a string of %d bytes, or one with no mark: %q", len(s), s)
			}
			whole = whole || strings.Contains(s, mark+text)
		}
		if !whole && len(found) < maxStrings && !bytes.Contains(before, marks[0]) {
			t.Errorf("%q is not read whole after %q: %q", path, before, found)
		}
	})
}

// FuzzRead: every file of a folder is listed once, under its own name, with
// its own bytes, however it is named; a folder that is not walked is said.
func FuzzRead(f *testing.F) {
	f.Add("a.sh\x00b/c.txt\x00b/d/e\x00", "id\n")
	f.Add("-\x00a b\x00a\nb\x00\u202e\x00..a\x00...\x00\\\x00a\\b\x00:\x00con\x00$DATA\x00a:$DATA\x00", "x")
	f.Add("\xff\x00\xfe\x00a.SH\x00A.sh\x00a.sh.\x00a.sh \x00.sh\x00sh\x00", "")
	f.Add(strings.Repeat("a/", 17)+"b\x00", "x")
	f.Fuzz(func(t *testing.T, joined, content string) {
		if len(joined) > 400 || len(content) > 1<<10 {
			t.Skip()
		}
		folder := t.TempDir()
		root, err := os.OpenRoot(folder)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		number := 0
		for name := range strings.SplitSeq(joined, "\x00") {
			if name == "" || path.Clean(name) != name || path.IsAbs(name) || !filepath.IsLocal(filepath.FromSlash(name)) || name == "." {
				continue
			}
			number++
			// A name the system does not take names no file.
			if root.MkdirAll(path.Dir(name), 0o700) == nil {
				_ = root.WriteFile(name, []byte(content+"\n# "+strconv.Itoa(number)), 0o600)
			}
		}
		// The files are read back: to some systems "a.SH", "A.sh" and "a.sh." are one.
		made := map[string]string{}
		err = filepath.WalkDir(folder, func(at string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			name, err := filepath.Rel(folder, at)
			if err != nil {
				return err
			}
			data, err := root.ReadFile(name)
			made[filepath.ToSlash(name)] = string(data)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		src, err := Scope{Depth: MaxDepth, Keep: 1 << 20}.Open(folder)
		if err != nil {
			t.Fatal(err)
		}
		defer src.Close()
		given := map[string]string{}
		res := src.Each(nil)
		for _, file := range res.Files {
			if _, twice := given[file.Path]; twice || file.Name != path.Base(file.Path) || file.Note == evidence.Unreadable {
				t.Errorf("%q is listed twice, under the name %q, or is not read: %q", file.Path, file.Name, file.Note)
			}
			if given[file.Path] = made[file.Path]; file.Size != int64(len(made[file.Path])) {
				t.Errorf("%q has %d bytes, want %d", file.Path, file.Size, len(made[file.Path]))
			}
			if text, is := decode([]byte(made[file.Path])); is && (file.Note != "" || src.Text(file.Path) != text) {
				t.Errorf("the text of %q is %q (%s), want %q", file.Path, src.Text(file.Path), file.Note, text)
			}
		}
		for name := range made {
			_, listed := given[name]
			if skipped := slices.ContainsFunc(res.Skipped, func(dir string) bool { return strings.HasPrefix(name, dir+"/") }); listed == skipped {
				t.Errorf("%q is listed: %t, and in a folder that is said to be left out: %t (%q)", name, listed, skipped, res.Skipped)
			}
		}
		if len(given) > len(made) {
			t.Errorf("%q are listed, and %q were made", slices.Sorted(maps.Keys(given)), slices.Sorted(maps.Keys(made)))
		}
	})
}

// knot is a volume in memory whose folders may name one another, as those of
// a crafted or a damaged image do. A folder is known by its number.
type knot struct {
	folders map[string][]node
	listed  int
}

func (k *knot) id(dir string) string {
	at := "0"
	for name := range strings.SplitSeq(strings.Trim(dir, "/"), "/") {
		if name == "" {
			continue
		}
		i := slices.IndexFunc(k.folders[at], func(n node) bool { return n.name == name && n.dir })
		if i < 0 {
			return ""
		}
		at = k.folders[at][i].id
	}
	return at
}

func (k *knot) list(dir string) ([]node, error) {
	k.listed++
	at := k.id(dir)
	if at == "" {
		return nil, os.ErrNotExist
	}
	return k.folders[at], nil
}

func (k *knot) open(string, node) (io.ReadCloser, facts, error) {
	return io.NopCloser(strings.NewReader("id\n")), facts{}, nil
}

// tied makes a knot of up to eight folders, each with one file. Two numbers
// make one name: the folder it stands in and the one it leads to.
func tied(edges []byte) *knot {
	k := &knot{folders: map[string][]node{}}
	for i := range 8 {
		id := strconv.Itoa(i)
		k.folders[id] = []node{{name: "file" + id, regular: true, info: func() facts { return facts{} }}}
	}
	for i := 0; i+1 < len(edges); i += 2 {
		from, to := strconv.Itoa(int(edges[i]%8)), strconv.Itoa(int(edges[i+1]%8))
		k.folders[from] = append(k.folders[from], node{name: string(rune('a' + i/2)), dir: true, id: to})
	}
	return k
}

// below lists the numbers of the folders at and under one.
func (k *knot) below(id string, seen map[string]bool) {
	if seen[id] {
		return
	}
	seen[id] = true
	for _, n := range k.folders[id] {
		if n.dir {
			k.below(n.id, seen)
		}
	}
}

// FuzzVolume: a search of a volume ends though its folders name one another,
// finds every folder the pattern names, and reads each file once.
func FuzzVolume(f *testing.F) {
	f.Add([]byte{0, 1, 1, 2, 2, 3}, "/a/**/c")
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0}, "/**/x")
	f.Add([]byte{0, 1, 1, 0, 0, 1, 1, 0}, "/**/a/**/b")
	f.Add([]byte{0, 1, 0, 2, 1, 3, 2, 3}, "/*")
	f.Add([]byte{0, 1, 1, 1}, "/a")
	f.Fuzz(func(t *testing.T, edges []byte, pattern string) {
		wanted := parts(pattern)
		if len(edges) > 24 || len(wanted) > 4 || CheckPattern(pattern) != nil {
			t.Skip()
		}
		k := tied(edges)
		// The folders the pattern names on some way that meets no folder twice.
		named := map[string]bool{}
		var follow func(id string, way []string, met []string)
		follow = func(id string, way, met []string) {
			if names(wanted, way) {
				k.below(id, named)
			}
			for _, n := range k.folders[id] {
				if n.dir && !slices.Contains(met, n.id) {
					follow(n.id, append(slices.Clip(way), n.name), append(slices.Clip(met), n.id))
				}
			}
		}
		follow("0", nil, []string{"0"})
		found, err := matched(k, wanted)
		if err != nil {
			t.Fatal(err)
		}
		if most := 2 * (8*(len(wanted)+1) + 1); k.listed > most {
			t.Fatalf("%d folders were listed of a volume of 8, by a pattern of %d parts", k.listed, len(wanted))
		}
		r, err := newReader(1<<10, Scope{Depth: MaxDepth})
		if err != nil {
			t.Fatal(err)
		}
		src := &source{tree: k, shown: func(at string) string { return at }}
		r.walk(src, found...)
		times := map[string]int{}
		for _, file := range r.found {
			times[file.name]++
		}
		for id := range named {
			if times["file"+id] != 1 {
				t.Errorf("%q names the folder %s, whose file is read %d times (%v, %q)", pattern, id, times["file"+id], edges, found)
			}
		}
	})
}

// names reports whether a way of folders is one the parts of a pattern name.
func names(pattern, way []string) bool {
	if len(pattern) == 0 {
		return len(way) == 0
	}
	if pattern[0] == everyLevel {
		return names(pattern[1:], way) || len(way) > 0 && names(pattern, way[1:])
	}
	if len(way) == 0 {
		return false
	}
	ok, _ := path.Match(strings.ToLower(pattern[0]), way[0])
	return ok && names(pattern[1:], way[1:])
}

package inventory

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/get-sybers/slopmop/internal/evidence"
	"github.com/get-sybers/slopmop/internal/evidencetest"
	"github.com/get-sybers/slopmop/internal/golden"
)

func TestReadFixtures(t *testing.T) {
	for _, name := range evidencetest.List() {
		t.Run(name, func(t *testing.T) {
			res, err := Read(evidencetest.Copy(t, name), 0)
			if err != nil {
				t.Fatal(err)
			}
			files := res.Files
			var out bytes.Buffer
			for _, f := range files {
				stamp := "-"
				if f.Stamped {
					stamp = f.Stamp.Text
				}
				fmt.Fprintf(&out, "%s\t%s\t%d\t%d\t%s\t%s\t%s\t%q\n", f.Path, f.Role, f.Size, f.Lines,
					f.Modified.Format(time.RFC3339), stamp, f.SHA256, f.Note)
			}
			golden.Check(t, name, out.Bytes())
		})
	}
}

func TestReadClassifies(t *testing.T) {
	utf16le := []byte{0xFF, 0xFE, 'a', 0, '\r', 0, '\n', 0, 'b', 0}
	utf16be := []byte{0xFE, 0xFF, 0, 'a', 0, '\n', 0, 'b', 0, '\n'}
	utf32le := []byte{0xFF, 0xFE, 0, 0, 'a', 0, 0, 0, '\n', 0, 0, 0}
	cases := []struct {
		name  string
		file  string
		data  []byte
		role  evidence.Role
		lines int
		note  evidence.Note
	}{
		{"script by extension", "a.sh", []byte("echo hi\n"), evidence.Script, 1, ""},
		{"extension case is ignored", "A.PS1", []byte("Get-Date\r\n"), evidence.Script, 1, ""},
		{"output by extension", "a.log", []byte("one\ntwo"), evidence.Output, 2, ""},
		{"staging extension", "a.bin", []byte("text"), evidence.Output, 1, ""},
		{"json report", "report.json", []byte("{}\n"), evidence.Output, 1, ""},
		{"json lines report", "events.jsonl", []byte("{}\n{}\n"), evidence.Output, 2, ""},
		{"xml report", "scan.XML", []byte("<a/>\n"), evidence.Output, 1, ""},
		{"html report", "summary.html", []byte("<p>x</p>\n"), evidence.Output, 1, ""},
		{"htm report", "summary.htm", []byte("<p>x</p>"), evidence.Output, 1, ""},
		{"unknown extension", "a.xyz", []byte("text"), evidence.Other, 1, ""},
		{"empty file", "empty.txt", nil, evidence.Output, 0, ""},
		{"crlf folds", "crlf.txt", []byte("a\r\nb\r\n"), evidence.Output, 2, ""},
		{"lone cr is kept", "cr.txt", []byte("a\rb"), evidence.Output, 1, ""},
		{"utf-8 with a mark", "bom.txt", []byte("\xEF\xBB\xBFa\n"), evidence.Output, 1, ""},
		{"only a utf-8 mark", "onlybom.txt", []byte("\xEF\xBB\xBF"), evidence.Output, 0, ""},
		{"utf-16 little endian", "le.txt", utf16le, evidence.Output, 2, ""},
		{"utf-16 big endian", "be.txt", utf16be, evidence.Output, 2, ""},
		{"utf-16 with an odd byte", "odd.txt", append(bytes.Clone(utf16be), 0x41), evidence.Output, 3, ""},
		{"utf-32 little endian", "u32.txt", utf32le, evidence.Output, 1, ""},
		{"utf-32 big endian is binary", "u32be.txt", []byte{0, 0, 0xFE, 0xFF, 0, 0, 0, 'a'}, evidence.Output, 0, evidence.Binary},
		{"utf-16 without a mark is binary", "raw16.txt", []byte{'a', 0, 'b', 0}, evidence.Output, 0, evidence.Binary},
		{"nul byte", "nul.out", []byte("a\x00b"), evidence.Output, 0, evidence.Binary},
		{"nul after the sniffed bytes", "late.txt", append(bytes.Repeat([]byte("a"), sniff), 0), evidence.Output, 1, ""},
		{"invalid utf-8 is text", "bad.txt", []byte("a\xff\n"), evidence.Output, 1, ""},
		{"bash shebang", "run", []byte("#!/bin/bash\nid\n"), evidence.Script, 2, ""},
		{"sh shebang", "run", []byte("#! /bin/sh\n"), evidence.Script, 1, ""},
		{"pwsh shebang", "run", []byte("#!/usr/bin/env pwsh\n"), evidence.Script, 1, ""},
		{"env bash is not a shebang rule", "run", []byte("#!/usr/bin/env bash\n"), evidence.Other, 1, ""},
		{"python shebang", "run", []byte("#!/usr/bin/python3\n"), evidence.Script, 1, ""},
		{"env python shebang", "run", []byte("#!/usr/bin/env python\n"), evidence.Script, 1, ""},
		{"python extension", "run.py", []byte("import os\n"), evidence.Script, 1, ""},
		{"shebang does not move an output", "run.txt", []byte("#!/bin/bash\n"), evidence.Output, 1, ""},
		{"shebang after the first byte", "run", []byte("\n#!/bin/bash\n"), evidence.Other, 2, ""},
		{"hidden file", ".bashrc", []byte("x\n"), evidence.Other, 1, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			folder := t.TempDir()
			if err := os.WriteFile(filepath.Join(folder, c.file), c.data, 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := Read(folder, 0)
			if err != nil {
				t.Fatal(err)
			}
			files := res.Files
			if len(files) != 1 {
				t.Fatalf("%d files, want 1", len(files))
			}
			f := files[0]
			if f.Path != c.file || f.Name != c.file {
				t.Errorf("path %q name %q, want %q", f.Path, f.Name, c.file)
			}
			if f.Role != c.role || f.Lines != c.lines || f.Note != c.note {
				t.Errorf("role %q lines %d note %q, want %q %d %q", f.Role, f.Lines, f.Note, c.role, c.lines, c.note)
			}
			if f.Size != int64(len(c.data)) {
				t.Errorf("size %d, want %d", f.Size, len(c.data))
			}
			if len(f.SHA256) != 64 {
				t.Errorf("sha256 %q is not 64 hex characters", f.SHA256)
			}
		})
	}
}

func TestReadOversize(t *testing.T) {
	folder := t.TempDir()
	for name, data := range map[string]string{"at.txt": "12345678", "over.sh": "123456789"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	src, err := Scope{}.open(folder, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	res := src.Each(nil)
	files := res.Files
	at, over := files[0], files[1]
	if at.Note != "" || at.Lines != 1 {
		t.Errorf("at the limit: note %q lines %d, want text with 1 line", at.Note, at.Lines)
	}
	if over.Note != evidence.Oversize || over.Lines != 0 || over.Role != evidence.Script {
		t.Errorf("over the limit: note %q lines %d role %q", over.Note, over.Lines, over.Role)
	}
	const want = "15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225"
	if over.SHA256 != want || over.Size != 9 {
		t.Errorf("over the limit: sha256 %s size %d, want %s 9", over.SHA256, over.Size, want)
	}
}

func wide(s string) []byte {
	out := make([]byte, 0, 2*len(s))
	for i := range len(s) {
		out = append(out, s[i], 0)
	}
	return out
}

func TestReadFindsAddressesInBytes(t *testing.T) {
	looked := []string{"benjamin@gentilkiwi.com", "vincent.letoux@gmail.com"}
	binary := func(parts ...[]byte) []byte {
		return slices.Concat(append([][]byte{[]byte("MZ\x90\x00\x03\x00")}, parts...)...)
	}
	cases := []struct {
		name string
		file string
		data []byte
		want []string
	}{
		{"ASCII in a binary", "a.exe", binary([]byte("( benjamin@gentilkiwi.com )\x00")), []string{"benjamin@gentilkiwi.com"}},
		{"UTF-16 in a binary, in any case", "b.dll", binary(wide("( BENJAMIN@GentilKiwi.com )"), wide("Vincent.LeToux@gmail.com")), looked},
		{"an address run into other text", "c.exe", binary([]byte("vincent.letoux@gmail.comhttps")), []string{"vincent.letoux@gmail.com"}},
		{"an address not looked for", "d.exe", binary([]byte("alice@corp.example\x00")), nil},
		{"part of an address", "e.exe", binary([]byte("benjamin@gentilkiwi.co\x00"), wide("@gentilkiwi.com")), nil},
		{"a text, which the trace reads", "f.txt", []byte("Benjamin DELPY ( benjamin@gentilkiwi.com )\n"), nil},
	}
	folder := t.TempDir()
	for _, c := range cases {
		if err := os.WriteFile(filepath.Join(folder, c.file), c.data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Scope{Addresses: looked}.ReadAll(folder)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		if got := res.Files[i].Addresses; !slices.Equal(got, c.want) {
			t.Errorf("%s: %s holds %q, want %q", c.name, res.Files[i].Path, got, c.want)
		}
	}
	over := filepath.Join(t.TempDir(), "big.log")
	if err = os.WriteFile(over, []byte("line\nvincent.letoux@gmail.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := Scope{Addresses: looked}.open(filepath.Dir(over), 8)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	res = src.all()
	if f := res.Files[0]; f.Note != evidence.Oversize || !slices.Equal(f.Addresses, []string{"vincent.letoux@gmail.com"}) {
		t.Errorf("over the limit: note %q addresses %q", f.Note, f.Addresses)
	}
}

// An address is found wherever the pieces of a file split it.
func TestScanFindsAnAddressAcrossPieces(t *testing.T) {
	index := indexAddresses([]string{"benjamin@gentilkiwi.com"})
	for _, written := range [][]byte{wide("benjamin@gentilkiwi.com"), []byte("benjamin@gentilkiwi.com")} {
		data := slices.Concat(bytes.Repeat([]byte{0}, 100), written, []byte{0})
		for size := 1; size <= len(data); size++ {
			s := index.scan()
			for start := 0; start < len(data); start += size {
				if _, err := s.Write(data[start:min(start+size, len(data))]); err != nil {
					t.Fatal(err)
				}
			}
			if got := s.held(); !slices.Equal(got, []string{"benjamin@gentilkiwi.com"}) {
				t.Fatalf("%q in pieces of %d bytes: %q", written, size, got)
			}
		}
	}
	if got := indexAddresses(nil).scan().held(); got != nil {
		t.Errorf("nothing looked for: %q", got)
	}
}

func TestReadSkipsWhatIsNotARegularFile(t *testing.T) {
	folder := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	for _, p := range []string{filepath.Join(folder, "kept.txt"), outside} {
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(folder, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "sub", "deep.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"escape.txt": outside, "inside.txt": "kept.txt"} {
		if err := os.Symlink(target, filepath.Join(folder, link)); err != nil {
			t.Skipf("symbolic links are not available: %v", err)
		}
	}
	res, err := Read(folder, 0)
	if err != nil {
		t.Fatal(err)
	}
	files := res.Files
	if len(files) != 1 || files[0].Path != "kept.txt" {
		t.Errorf("files = %+v, want only kept.txt", files)
	}
}

func TestReadUnreadable(t *testing.T) {
	folder := t.TempDir()
	locked := filepath.Join(folder, "locked.txt")
	if err := os.WriteFile(locked, []byte("x\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	if h, err := os.Open(locked); err == nil {
		h.Close()
		t.Skip("this user can read a file with no permissions")
	}
	res, err := Read(folder, 0)
	if err != nil {
		t.Fatal(err)
	}
	files := res.Files
	if len(files) != 1 || files[0].Note != evidence.Unreadable || files[0].SHA256 != "" {
		t.Errorf("files = %+v, want one unreadable row without a hash", files)
	}
}

func TestReadEmptyFolder(t *testing.T) {
	res, err := Read(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	files := res.Files
	if len(files) != 0 {
		t.Errorf("%d files, want 0", len(files))
	}
}

func TestReadNotFolder(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"missing": filepath.Join(t.TempDir(), "missing"), "a file": file} {
		t.Run(name, func(t *testing.T) {
			if _, err := Read(path, 0); !errors.Is(err, ErrNotFolder) {
				t.Errorf("Read(%s) error = %v, want ErrNotFolder", name, err)
			}
		})
	}
}

// writeTree writes each slash-separated path below folder, making its parents.
func writeTree(t *testing.T, folder string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		full := filepath.Join(folder, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("#!/bin/bash\nid\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadDepth(t *testing.T) {
	folder := t.TempDir()
	writeTree(t, folder, "top.sh", "host1/20250301_101500_recon.sh", "host1/out/recon.txt", "host2/a/b/deep")
	if err := os.Mkdir(filepath.Join(folder, "empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	all := []string{"host1/20250301_101500_recon.sh", "host1/out/recon.txt", "host2/a/b/deep", "top.sh"}
	cases := []struct {
		name    string
		depth   int
		files   []string
		skipped []string
	}{
		{"flat", 0, []string{"top.sh"}, nil},
		{"one level", 1, []string{"host1/20250301_101500_recon.sh", "top.sh"}, []string{"host1/out", "host2/a"}},
		{"two levels", 2, all[:2:2], []string{"host2/a/b"}},
		{"three levels", 3, all, nil},
		{"the limit", MaxDepth, all, nil},
	}
	cases[2].files = append(cases[2].files, "top.sh")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := ReadAll(folder, c.depth)
			if err != nil {
				t.Fatal(err)
			}
			paths := make([]string, len(res.Files))
			for i, f := range res.Files {
				paths[i] = f.Path
				if f.Name != filepath.Base(f.Path) {
					t.Errorf("%s: name %q, want the last element", f.Path, f.Name)
				}
				if res.Texts[f.Path] == "" {
					t.Errorf("%s: no text kept", f.Path)
				}
			}
			if !slices.Equal(paths, c.files) {
				t.Errorf("files = %q, want %q", paths, c.files)
			}
			if !slices.Equal(res.Skipped, c.skipped) {
				t.Errorf("skipped = %q, want %q", res.Skipped, c.skipped)
			}
		})
	}
}

func TestReadDepthClassifiesByLastElement(t *testing.T) {
	folder := t.TempDir()
	writeTree(t, folder, "20250301_101500.d/run", "logs.txt/20250302_090000_step.ps1")
	res, err := Read(folder, MaxDepth)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 2 {
		t.Fatalf("%d files, want 2", len(res.Files))
	}
	run, step := res.Files[0], res.Files[1]
	if run.Role != evidence.Script || run.Stamped {
		t.Errorf("%s: role %q stamped %t, want a script by shebang without a stamp", run.Path, run.Role, run.Stamped)
	}
	if step.Role != evidence.Script || !step.Stamped {
		t.Errorf("%s: role %q stamped %t, want a stamped script", step.Path, step.Role, step.Stamped)
	}
}

func TestReadDepthDoesNotFollowLinks(t *testing.T) {
	folder, outside := t.TempDir(), t.TempDir()
	writeTree(t, folder, "sub/kept.sh")
	writeTree(t, outside, "secret.sh")
	for link, target := range map[string]string{"escape": outside, "sub/loop": folder, "sub/again": "."} {
		if err := os.Symlink(target, filepath.Join(folder, filepath.FromSlash(link))); err != nil {
			t.Skipf("symbolic links are not available: %v", err)
		}
	}
	res, err := Read(folder, MaxDepth)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || res.Files[0].Path != "sub/kept.sh" || len(res.Skipped) != 0 {
		t.Errorf("files = %+v skipped = %q, want only sub/kept.sh", res.Files, res.Skipped)
	}
}

func TestReadDepthUnreadableFolder(t *testing.T) {
	folder := t.TempDir()
	writeTree(t, folder, "open/a.sh", "locked/b.sh")
	locked := filepath.Join(folder, "locked")
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // a folder needs its search bit before the test can remove it
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	if _, err := os.ReadDir(locked); err == nil {
		t.Skip("this user can read a folder with no permissions")
	}
	res, err := Read(folder, MaxDepth)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 1 || res.Files[0].Path != "open/a.sh" || !slices.Equal(res.Skipped, []string{"locked"}) {
		t.Errorf("files = %+v skipped = %q, want open/a.sh and locked skipped", res.Files, res.Skipped)
	}
}

// A scope with a watch tells of each file once, calls what it is handed
// back, and reads what ReadAll reads.
func TestScopeTellsOfEveryFile(t *testing.T) {
	folder := evidencetest.Copy(t, "linux")
	var mu sync.Mutex
	begun, done := map[string]int{}, 0
	watched, err := Scope{Depth: MaxDepth, Watch: func(path string) func() {
		mu.Lock()
		defer mu.Unlock()
		begun[path]++
		return func() {
			mu.Lock()
			defer mu.Unlock()
			done++
		}
	}}.ReadAll(folder)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range watched.Files {
		if begun[f.Path] != 1 {
			t.Errorf("%s is told of %d times, want once", f.Path, begun[f.Path])
		}
	}
	if len(begun) != len(watched.Files) || done != len(watched.Files) || len(watched.Files) == 0 {
		t.Errorf("%d files are told of and %d readings done, want %d of each", len(begun), done, len(watched.Files))
	}
	plain, err := ReadAll(folder, MaxDepth)
	if err != nil || !reflect.DeepEqual(watched, plain) {
		t.Errorf("the result differs from the one ReadAll gives (%v)", err)
	}
}

// A scope with a window reads only the files whose time is in it, and says
// how many it left out; a file that is left out is not opened.
func TestScopeReadsAWindow(t *testing.T) {
	folder := evidencetest.Copy(t, "linux")
	// A file with no time in its name is placed by when it was last modified.
	untimed := filepath.Join(folder, "notes.txt")
	if err := os.WriteFile(untimed, []byte("notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	modified := time.Date(2026, 10, 22, 9, 12, 0, 0, time.UTC)
	if err := os.Chtimes(untimed, modified, modified); err != nil {
		t.Fatal(err)
	}
	whole, err := ReadAll(folder, MaxDepth)
	if err != nil {
		t.Fatal(err)
	}
	at := func(hour, minute int) time.Time { return time.Date(2026, 10, 22, hour, minute, 0, 0, time.UTC) }
	for _, tt := range []struct {
		name        string
		from, until time.Time
		want        []string
	}{
		{"both sides", at(9, 10), at(9, 20), []string{"20261022_091000_step03_privesc.sh", "20261022_091500_step04_persist.sh", "20261022_092000_step05_evade.sh", "notes.txt"}},
		{"from alone", at(9, 30), time.Time{}, []string{"20261022_093000_step07_channel.py", "audit_20261022_093500.jsonl"}},
		{"until alone", time.Time{}, at(9, 0), []string{"20261022_090000_step01_recon.sh"}},
		{"nothing in it", at(12, 0), at(13, 0), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Scope{Depth: MaxDepth, From: tt.from, Until: tt.until}.ReadAll(folder)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range res.Files {
				got = append(got, f.Path)
				if !f.Within(tt.from, tt.until) {
					t.Errorf("%s was read, and its time %v is outside the window", f.Path, f.Time())
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("read %q, want %q", got, tt.want)
			}
			if res.Outside != len(whole.Files)-len(tt.want) || len(res.Texts) != len(tt.want) {
				t.Errorf("%d files left out and %d texts kept, want %d and %d", res.Outside, len(res.Texts), len(whole.Files)-len(tt.want), len(tt.want))
			}
		})
	}
	// With no window nothing is left out.
	if whole.Outside != 0 || len(whole.Files) != 15 {
		t.Errorf("no window: %d files read and %d left out, want 15 and 0", len(whole.Files), whole.Outside)
	}
}

// A file whose entries are dated one by one is read whatever its own time:
// the window is counted on its entries. Only its first bytes say so, and a
// file of another kind outside the window is not read.
func TestScopeReadsAFileOfDatedEntriesWhateverItsTime(t *testing.T) {
	folder := t.TempDir()
	late := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	entry := "2026-10-22 entry\n"
	long := strings.Repeat(entry, headBytes/len(entry)+10)
	for name, text := range map[string]string{
		"access.log":  entry + entry,
		"long.log":    long,
		"mixed.log":   long + "prose at the end\n",
		"notes.txt":   "prose\n",
		"opening.txt": entry + "prose after it\n",
		"empty.log":   "",
		"image.bin":   "\x00\x01" + entry,
	} {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, late, late); err != nil {
			t.Fatal(err)
		}
	}
	// Every line is an entry, as every line of a web-server log is a request.
	dated := func(f evidence.File, text string) bool {
		return f.Role != evidence.Script && text != "" && strings.Count(text, entry)*len(entry) == len(text)
	}
	until := time.Date(2026, 10, 23, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name    string
		scope   Scope
		want    []string
		outside int
	}{
		{"entries that are dated", Scope{Until: until, Dated: dated}, []string{"access.log", "long.log"}, 5},
		{"no word of entries", Scope{Until: until}, nil, 7},
		{"no window", Scope{Dated: dated}, []string{"access.log", "empty.log", "image.bin", "long.log", "mixed.log", "notes.txt", "opening.txt"}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res, err := tt.scope.ReadAll(folder)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range res.Files {
				got = append(got, f.Path)
				if tt.outside > 0 && (f.SHA256 == "" || res.Texts[f.Path] == "") {
					t.Errorf("%s is read with the hash %q and %d bytes of text", f.Path, f.SHA256, len(res.Texts[f.Path]))
				}
			}
			if !slices.Equal(got, tt.want) || res.Outside != tt.outside {
				t.Errorf("read %q with %d left out, want %q with %d", got, res.Outside, tt.want, tt.outside)
			}
		})
	}
}

// A file is read with the time it was made, where its file system records
// one, and a file made and then changed keeps both.
func TestReadKeepsWhenAFileWasMade(t *testing.T) {
	folder := t.TempDir()
	began := time.Now().Add(-2 * time.Second)
	path := filepath.Join(folder, "a.sh")
	if err := os.WriteFile(path, []byte("id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	res, err := ReadAll(folder, MaxDepth)
	if err != nil || len(res.Files) != 1 {
		t.Fatalf("ReadAll gives %d files (%v), want one", len(res.Files), err)
	}
	f := res.Files[0]
	if f.Created.IsZero() {
		t.Skip("this file system records no creation time")
	}
	if ended := time.Now().Add(2 * time.Second); f.Created.Before(began) || f.Created.After(ended) || f.Created.Location() != time.UTC {
		t.Errorf("the file was made at %s, want a time in UTC from %s until %s", f.Created, began.UTC(), ended.UTC())
	}
	if !f.Modified.Equal(later) {
		t.Errorf("the file was last changed at %s, want %s", f.Modified, later.UTC())
	}
	if at, recorded := f.Made(); !recorded || !at.Equal(f.Created) {
		t.Errorf("Made() = %s, %t, want the creation time %s", at, recorded, f.Created)
	}
}

// A source visits each file once with its text, in any order, and gives the
// same text again when it is asked: out of what it holds, or by opening the
// file again where it holds none.
func TestSourceGivesATextAgain(t *testing.T) {
	folder := evidencetest.Copy(t, "linux")
	binary := filepath.Join(folder, "dropped.bin")
	if err := os.WriteFile(binary, []byte{'M', 'Z', 0, 0, 1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, keep := range []int64{0, 600, 1 << 30} {
		t.Run(strconv.FormatInt(keep, 10), func(t *testing.T) {
			src, err := Scope{Keep: keep}.Open(folder)
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			var mu sync.Mutex
			texts, places := map[string]string{}, map[int]string{}
			res := src.Each(func(i int, f evidence.File, text string) {
				mu.Lock()
				defer mu.Unlock()
				texts[f.Path], places[i] = text, f.Path
			})
			if len(res.Files) != 15 || src.Len() != 15 || len(texts) != 15 || res.Texts != nil {
				t.Fatalf("%d files, %d listed, %d visited, texts held %t; want 15 of each and none held", len(res.Files), src.Len(), len(texts), res.Texts != nil)
			}
			// A file has its place by its path.
			for i, f := range res.Files {
				if places[i] != f.Path {
					t.Errorf("place %d is of %q, want %q", i, places[i], f.Path)
				}
			}
			for at, text := range texts {
				if got := src.Text(at); got != text {
					t.Errorf("%s reads again as %d bytes, want the %d of its visit", at, len(got), len(text))
				}
			}
			if texts["dropped.bin"] != "" || src.Text("no such file") != "" {
				t.Error("a binary or a file that is not listed has a text")
			}
			if src.held.size > max(keep, 0) {
				t.Errorf("the source holds %d bytes of text, more than the %d it may", src.held.size, keep)
			}
			if keep == 0 && len(src.held.at) != 0 {
				t.Errorf("a source that may hold nothing holds %d texts", len(src.held.at))
			}
			if keep == 1<<30 && len(src.held.at) != 15 {
				t.Errorf("a source that may hold every text holds %d of 15", len(src.held.at))
			}
		})
	}
}

// What a source holds is the texts read last, and a text that is asked for
// stays while others go.
func TestTextsLetGoOfTheOldest(t *testing.T) {
	held := texts{budget: 10}
	held.offer("a", "aaaa")
	held.offer("b", "bbbb")
	if _, ok := held.of("a"); !ok {
		t.Fatal("a text within the budget is not held")
	}
	held.offer("c", "cccc")
	if _, ok := held.of("b"); ok {
		t.Error("the text read longest ago is still held past the budget")
	}
	for _, path := range []string{"a", "c"} {
		if text, ok := held.of(path); !ok || text != strings.Repeat(path, 4) {
			t.Errorf("%s is held as %q (%t)", path, text, ok)
		}
	}
	held.offer("d", strings.Repeat("d", 11))
	if _, ok := held.of("d"); ok || held.size != 8 {
		t.Errorf("a text over the whole budget is held, or took others with it: %d bytes held", held.size)
	}
}

// halfTree lists a folder in part: what it could read stands beside the error.
type halfTree struct{}

func (halfTree) list(dir string) ([]node, error) {
	if dir == "/" {
		return []node{{name: "damaged", dir: true}}, nil
	}
	return []node{{name: "kept.sh", regular: true}}, errors.New("a part of the index cannot be read")
}

func (halfTree) open(string, node) (io.ReadCloser, facts, error) { return nil, facts{}, errNotRegular }

func TestWalkKeepsWhatADamagedFolderLists(t *testing.T) {
	r, err := newReader(maxTextBytes, Scope{Depth: MaxDepth})
	if err != nil {
		t.Fatal(err)
	}
	err = r.walk(&source{tree: halfTree{}, shown: func(at string) string { return at }}, "/", 0)
	if err != nil || len(r.found) != 1 || r.found[0].path != "/damaged/kept.sh" || !slices.Equal(r.skipped, []string{"/damaged"}) {
		t.Errorf("found %+v, skipped %q, %v; want /damaged/kept.sh, and /damaged among the skipped", r.found, r.skipped, err)
	}
}

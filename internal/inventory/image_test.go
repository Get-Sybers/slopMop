package inventory

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/get-sybers/slopmop/internal/evidence"
	"github.com/get-sybers/slopmop/internal/evidencetest"
)

func paths(files []evidence.File) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = f.Path
	}
	return out
}

func moment(text string) time.Time {
	when, err := time.Parse(time.RFC3339, text)
	if err != nil {
		panic(err)
	}
	return when
}

// copiedOut puts the files of a fixture where an image fixture holds them,
// below a folder of this system, with the times a copy keeps.
func copiedOut(t *testing.T, name, held string) string {
	t.Helper()
	base := t.TempDir()
	target := filepath.Join(base, filepath.FromSlash(held))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(evidencetest.Copy(t, name), target); err != nil {
		t.Fatal(err)
	}
	return base
}

// A folder of an image reads as the same files copied out of it do.
func TestReadImageGivesWhatTheFolderGives(t *testing.T) {
	scope := Scope{Depth: MaxDepth}
	image, err := scope.ReadImage(evidencetest.Image(t, "linux"), evidencetest.ImageFolder)
	if err != nil {
		t.Fatal(err)
	}
	folder, err := scope.ReadAll(copiedOut(t, "linux", evidencetest.ImageFolder))
	if err != nil {
		t.Fatal(err)
	}
	if len(image.Files) != len(folder.Files) || len(image.Files) != 14 {
		t.Fatalf("the image gives %d files and the folder %d, want 14 of each", len(image.Files), len(folder.Files))
	}
	for i, got := range image.Files {
		want := folder.Files[i]
		if got.Path != want.Path || got.Name != want.Name || got.Role != want.Role || got.Size != want.Size ||
			got.Lines != want.Lines || got.SHA256 != want.SHA256 || got.Note != want.Note || got.Stamp != want.Stamp ||
			!got.Modified.Equal(want.Modified) || !got.Time().Equal(want.Time()) {
			t.Errorf("the image gives %+v, the folder %+v", got, want)
		}
		if image.Texts[got.Path] != folder.Texts[want.Path] {
			t.Errorf("%s: the text of the image is not that of the folder", got.Path)
		}
		// The file was made three seconds before it was last changed, and only the image says so.
		if !got.Created.Equal(got.Modified.Add(-3*time.Second)) || !got.Changed.Equal(got.Modified) || !got.Accessed.Equal(got.Modified) {
			t.Errorf("%s: created %s changed %s accessed %s beside modified %s", got.Path, got.Created, got.Changed, got.Accessed, got.Modified)
		}
		origin := got.Origin
		if origin.Volume != "disk" || origin.Path != "/"+got.Path || origin.Record == "" || !filepath.IsAbs(origin.Image) {
			t.Errorf("%s: origin %+v", got.Path, origin)
		}
		if want.Origin != (evidence.Origin{}) {
			t.Errorf("%s: a file of a folder has the origin %+v", want.Path, want.Origin)
		}
	}
	if want := []Volume{{Name: "disk", Type: "ext4", Folders: 1}}; !slices.Equal(image.Volumes, want) {
		t.Errorf("volumes = %+v, want %+v", image.Volumes, want)
	}
}

// An NTFS volume reads as its files copied out do, a binary with the
// addresses it holds, and the files NTFS keeps for itself are not read.
func TestReadImageReadsNTFS(t *testing.T) {
	scope := Scope{Depth: MaxDepth, Addresses: []string{"benjamin@gentilkiwi.com"}}
	image, err := scope.ReadImage(evidencetest.Image(t, "windows"), `C:\`)
	if err != nil {
		t.Fatal(err)
	}
	folder, err := scope.ReadAll(evidencetest.Copy(t, "tooling"))
	if err != nil {
		t.Fatal(err)
	}
	if len(image.Files) != 8 || len(folder.Files) != 8 {
		t.Fatalf("the image gives %q and the folder %d files, want 8 of each", paths(image.Files), len(folder.Files))
	}
	held := 0
	for i, got := range image.Files {
		want := folder.Files[i]
		if got.Path != want.Path || got.Role != want.Role || got.Size != want.Size || got.Lines != want.Lines || got.SHA256 != want.SHA256 ||
			got.Note != want.Note || got.Stamp != want.Stamp || !slices.Equal(got.Addresses, want.Addresses) {
			t.Errorf("the image gives %+v, the folder %+v", got, want)
		}
		// The fixture was written into the image, so each file was last changed when it was made or after.
		if got.Modified.IsZero() || got.Created.After(got.Modified) || got.Origin.Volume != "p1" || got.Origin.Path != "/"+got.Path || got.Origin.Record == "" {
			t.Errorf("%s: created %s beside modified %s, origin %+v", got.Path, got.Created, got.Modified, got.Origin)
		}
		held += len(got.Addresses)
	}
	if held == 0 {
		t.Error("no binary of the image holds the address that was looked for")
	}
}

// A file that its folder names and whose record cannot be read is listed
// as unreadable, and its volume says how many such entries it has.
func TestReadImageCountsWhatAFolderNamesAndCannotRead(t *testing.T) {
	whole, err := Scope{Depth: MaxDepth}.ReadImage(evidencetest.Image(t, "windows"), "/")
	if err != nil {
		t.Fatal(err)
	}
	if whole.Volumes[0].Lost != 0 {
		t.Fatalf("a volume that is whole has %d lost entries", whole.Volumes[0].Lost)
	}
	gone := map[string]bool{"out_20261105_090010.txt": true, "svch.exe": true}
	var records []int
	for _, f := range whole.Files {
		if gone[f.Path] {
			record, failed := strconv.Atoi(f.Origin.Record)
			if failed != nil {
				t.Fatal(failed)
			}
			records = append(records, record)
		}
	}
	image := evidencetest.Written(t, "damaged.img", evidencetest.WithoutRecords(t, evidencetest.Volume(t, "windows"), records...))
	res, err := Scope{Depth: MaxDepth}.ReadImage(image, "/")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 8 {
		t.Fatalf("files = %q, want the 8 the folder names", paths(res.Files))
	}
	for _, f := range res.Files {
		if (f.Note == evidence.Unreadable) != gone[f.Path] {
			t.Errorf("%s has the note %q", f.Path, f.Note)
		}
	}
	if v := res.Volumes[0]; v.Lost != 2 || v.Failed || v.Folders != 1 {
		t.Errorf("the volume = %+v, want 2 lost entries of a volume that was read", v)
	}
	if got, want := Describe(res.Volumes), "p1 ntfs with 2 of its entries not read"; got != want {
		t.Errorf("the volumes are described as %q, want %q", got, want)
	}
}

func TestReadImageByPattern(t *testing.T) {
	image := evidencetest.Image(t, "linux")
	dropped, pulled := strings.TrimPrefix(evidencetest.Dropped, "/"), strings.TrimPrefix(evidencetest.Pulled, "/")
	for _, tt := range []struct {
		name, pattern string
		files         int
		want          []string
	}{
		{"a folder", "/home/alice/drop", 1, []string{dropped}},
		{"a folder without the slash it begins with", "home/bob", 1, []string{pulled}},
		{"backslashes", `\home\alice\drop\`, 1, []string{dropped}},
		{"another case", "/HOME/Alice", 1, []string{dropped}},
		{"a star for one folder", "/home/*/drop", 2, []string{dropped, pulled}},
		{"a class of characters", "/home/[ab]*", 2, []string{dropped, pulled}},
		{"two stars for any number of folders", "/**/drop", 2, []string{dropped, pulled}},
		{"two stars at the end", "/home/**", 2, []string{dropped, pulled}},
		{"a folder and one inside it", "/home/**/*", 2, []string{dropped, pulled}},
		{"the volume named", "disk:/home/bob", 1, []string{pulled}},
		{"the letter of a drive", `C:\home\bob`, 1, []string{pulled}},
		{"the root", "/", 16, nil},
		{"nothing at all", "", 16, nil},
		{"a link to a folder is not followed", "/srv/linked", 0, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Scope{Depth: MaxDepth}.ReadImage(image, tt.pattern)
			if tt.files == 0 {
				if !errors.Is(err, ErrNotFolder) {
					t.Fatalf("error %v, want ErrNotFolder", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Files) != tt.files || (tt.want != nil && !slices.Equal(paths(res.Files), tt.want)) {
				t.Errorf("files = %q, want %d: %q", paths(res.Files), tt.files, tt.want)
			}
			if len(res.Skipped) != 0 {
				t.Errorf("skipped %q", res.Skipped)
			}
		})
	}
}

func TestCheckPattern(t *testing.T) {
	for pattern, ok := range map[string]bool{"/srv/work": true, `C:\Users\*\Downloads\**`: true, "": true, "/home/[ab": false, "/a/[]/b": false} {
		if err := CheckPattern(pattern); (err == nil) != ok {
			t.Errorf("CheckPattern(%q) = %v, want ok %t", pattern, err, ok)
		}
	}
}

// A file that came to its volume after it was last changed is placed when it
// landed there, in the timeline and in a window of time.
func TestReadImagePlacesADroppedFileWhenItLanded(t *testing.T) {
	image := evidencetest.Image(t, "linux")
	landed, changed := moment("2026-10-22T09:40:00Z"), moment("2025-03-01T08:00:00Z")
	for _, tt := range []struct {
		name        string
		from, until time.Time
		want        int
	}{
		{"no window", time.Time{}, time.Time{}, 1},
		{"a window around when it landed", landed.Add(-time.Minute), landed.Add(time.Minute), 1},
		{"a window around when it was last changed", changed.Add(-time.Minute), changed.Add(time.Minute), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Scope{Depth: MaxDepth, From: tt.from, Until: tt.until}.ReadImage(image, "/home/alice")
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Files) != tt.want || res.Outside != 1-tt.want {
				t.Fatalf("%d files read and %d outside, want %d read", len(res.Files), res.Outside, tt.want)
			}
			if tt.want == 0 {
				return
			}
			f := res.Files[0]
			made, recorded := f.Made()
			if !f.Time().Equal(landed) || !made.Equal(landed) || !recorded || !f.Modified.Equal(changed) {
				t.Errorf("placed at %s, made at %s (recorded %t), modified %s; want %s, %s and %s", f.Time(), made, recorded, f.Modified, landed, landed, changed)
			}
		})
	}
}

// broken returns the image fixture with the table that says where its inodes
// lie wiped: its file system is recognised and cannot be read.
func broken(t *testing.T) []byte {
	t.Helper()
	data := evidencetest.Volume(t, "linux")
	clear(data[2048:4096])
	return data
}

// A volume with no known file system and one that cannot be read are named,
// and the rest of the image is read.
func TestReadImageReadsTheRestOfABrokenImage(t *testing.T) {
	good := evidencetest.Volume(t, "linux")
	disk := evidencetest.Disk(t, good, make([]byte, 1<<20), broken(t), good)
	res, err := Scope{Depth: MaxDepth}.ReadImage(disk, "/home/alice")
	if err != nil {
		t.Fatal(err)
	}
	dropped := strings.TrimPrefix(evidencetest.Dropped, "/")
	if want := []string{"p1/" + dropped, "p4/" + dropped}; !slices.Equal(paths(res.Files), want) {
		t.Errorf("files = %q, want %q", paths(res.Files), want)
	}
	for i, f := range res.Files {
		if want := []string{"p1", "p4"}[i]; f.Origin.Volume != want || f.Origin.Path != evidencetest.Dropped {
			t.Errorf("%s: origin %+v, want the volume %s and the path %s", f.Path, f.Origin, want, evidencetest.Dropped)
		}
	}
	if len(res.Volumes) != 4 {
		t.Fatalf("volumes = %+v, want four", res.Volumes)
	}
	for i, want := range []Volume{
		{Name: "p1", Type: "ext4", Folders: 1},
		{Name: "p2", Problem: noFileSystem},
		{Name: "p3", Type: "ext4", Failed: true},
		{Name: "p4", Type: "ext4", Folders: 1},
	} {
		got := res.Volumes[i]
		if got.Failed && got.Problem == "" {
			t.Errorf("%s failed and does not say why", got.Name)
		}
		if got.Failed {
			got.Problem = ""
		}
		if got != want {
			t.Errorf("volume %d = %+v, want %+v", i+1, res.Volumes[i], want)
		}
	}
	described := Describe(res.Volumes)
	for _, want := range []string{"p1 ext4", "p2 not read: " + noFileSystem, "p3 ext4 not read: ", "p4 ext4"} {
		if !strings.Contains(described, want) {
			t.Errorf("the volumes are described as %q, which lacks %q", described, want)
		}
	}

	one, err := Scope{Depth: MaxDepth}.ReadImage(disk, "p4:/home/alice")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{dropped}; !slices.Equal(paths(one.Files), want) || one.Files[0].Origin.Volume != "p4" {
		t.Errorf("the volume p4 alone gives %q of %+v, want %q", paths(one.Files), one.Files[0].Origin, want)
	}
	if _, err := (Scope{Depth: MaxDepth}).ReadImage(disk, "p3:/home/alice"); !errors.Is(err, ErrNotFolder) || !strings.Contains(err.Error(), "p3 ext4 not read") {
		t.Errorf("the volume that cannot be read alone: %v, want ErrNotFolder that names it", err)
	}
}

func TestReadImageRefusesWhatIsNoImage(t *testing.T) {
	text := filepath.Join(t.TempDir(), "notes.bin")
	if err := os.WriteFile(text, bytes.Repeat([]byte("no image\n"), 128), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{text, filepath.Join(t.TempDir(), "missing.E01")} {
		if _, err := (Scope{}).ReadImage(path, "/"); !errors.Is(err, ErrNotImage) {
			t.Errorf("%s: %v, want ErrNotImage", filepath.Base(path), err)
		}
	}
}

// member is one file of a collection.
type member struct{ name, text string }

// collection is what the collector UAC writes: its log, the files of the
// host under [root] and its own output beside them.
func collection() []member {
	// A collection is no smaller than a sector, so the digests fill one.
	var digests strings.Builder
	for i := range 32 {
		sum := sha256.Sum256([]byte{byte(i)})
		digests.WriteString(hex.EncodeToString(sum[:]) + "  /usr/bin/tool\n")
	}
	return []member{
		{"uac.log", "UAC 3.1.0\n"},
		{"hash_executables/sha256.txt", digests.String()},
		{"[root]/tmp/work/20261022_090000_recon.sh", "#!/bin/sh\nid\n"},
		{"[root]/tmp/work/out/passwd_20261022_090020.txt", "root:x:0:0:root:/root:/bin/bash\n"},
		{"live_response/process/ps.txt", "PID TTY TIME CMD\n"},
	}
}

func tarOf(t *testing.T, members []member) []byte {
	t.Helper()
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for _, m := range members {
		header := &tar.Header{Name: m.name, Mode: 0o600, Size: int64(len(m.text)), ModTime: moment("2026-10-22T09:00:03Z"), Format: tar.FormatPAX}
		if err := w.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(m.text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func zipOf(t *testing.T, members []member) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, m := range members {
		f, err := w.CreateHeader(&zip.FileHeader{Name: m.name, Method: zip.Deflate, Modified: moment("2026-10-22T09:00:03Z")})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(m.text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func gzipOf(t *testing.T, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// A collection reads as an image does: the files of the host are one volume
// and the output of the collector another.
func TestReadImageReadsACollection(t *testing.T) {
	plain := tarOf(t, collection())
	for name, data := range map[string][]byte{"uac.tar": plain, "uac.tar.gz": gzipOf(t, plain), "uac.zip": zipOf(t, collection())} {
		t.Run(name, func(t *testing.T) {
			temp := t.TempDir()
			t.Setenv("TMPDIR", temp)
			t.Setenv("TMP", temp)
			path := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(path, data, 0o400); err != nil {
				t.Fatal(err)
			}
			res, err := Scope{Depth: MaxDepth}.ReadImage(path, "/tmp/work")
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"tmp/work/20261022_090000_recon.sh", "tmp/work/out/passwd_20261022_090020.txt"}
			if !slices.Equal(paths(res.Files), want) {
				t.Fatalf("files = %q, want %q", paths(res.Files), want)
			}
			f := res.Files[0]
			if f.Role != evidence.Script || f.Lines != 2 || f.Origin.Volume != "[root]" || !f.Modified.Equal(moment("2026-10-22T09:00:03Z")) || !f.Created.IsZero() {
				t.Errorf("%+v", f)
			}
			if res.Texts[f.Path] != "#!/bin/sh\nid\n" {
				t.Errorf("text %q", res.Texts[f.Path])
			}
			all, err := Scope{Depth: MaxDepth}.ReadImage(path, "/")
			if err != nil {
				t.Fatal(err)
			}
			both := []string{"[root]/" + want[0], "[root]/" + want[1], "uac/hash_executables/sha256.txt", "uac/live_response/process/ps.txt", "uac/uac.log"}
			if !slices.Equal(paths(all.Files), both) {
				t.Errorf("the whole collection gives %q, want %q", paths(all.Files), both)
			}
			if left, err := os.ReadDir(temp); err != nil || len(left) != 0 {
				t.Errorf("the folder for temporary files holds %d entries after the read: %v", len(left), err)
			}
		})
	}
}

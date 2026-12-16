package volume_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/get-sybers/slopmop/internal/evidencetest"
	"github.com/get-sybers/slopmop/internal/volume"
)

func digest(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func open(t *testing.T, path string) *volume.Image {
	t.Helper()
	img, err := volume.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(img.Close)
	return img
}

func at(text string) time.Time {
	when, err := time.Parse(time.RFC3339, text)
	if err != nil {
		panic(err)
	}
	return when
}

// broken returns the fixture with the table that says where its inodes lie
// wiped: the file system is recognised and cannot be read.
func broken(t *testing.T) []byte {
	t.Helper()
	data := evidencetest.Volume(t, "linux")
	clear(data[2048:4096])
	return data
}

// A volume gives each file with the times its file system keeps, and a link
// is no regular file.
func TestOpenReadsAVolume(t *testing.T) {
	path := evidencetest.Image(t, "linux")
	before := digest(t, path)
	img := open(t, path)
	volumes := img.Volumes()
	if len(volumes) != 1 || volumes[0].Name != "disk" || volumes[0].Type != "ext4" || !volumes[0].Readable() {
		t.Fatalf("volumes = %+v, want one readable ext4 volume named disk", volumes)
	}
	v := volumes[0]
	listed, err := v.List(evidencetest.ImageFolder)
	if err != nil {
		t.Fatal(err)
	}
	regular := 0
	for _, e := range listed {
		if e.Regular {
			regular++
		}
	}
	if regular != 14 {
		t.Errorf("%s holds %d regular files, want 14", evidencetest.ImageFolder, regular)
	}
	dropped, err := v.Stat(evidencetest.Dropped)
	if err != nil {
		t.Fatal(err)
	}
	if !dropped.Regular || dropped.Dir || dropped.Record == "" {
		t.Errorf("%s = %+v, want a regular file with a record", evidencetest.Dropped, dropped)
	}
	for name, got := range map[string]time.Time{"created": dropped.Created, "modified": dropped.Modified, "changed": dropped.Changed, "accessed": dropped.Accessed} {
		want := at("2025-03-01T08:00:00Z")
		if name == "created" {
			want = at("2026-10-22T09:40:00Z")
		}
		if !got.Equal(want) {
			t.Errorf("%s was %s at %s, want %s", evidencetest.Dropped, name, got, want)
		}
	}
	for _, link := range []string{"/home/alice/drop/again.sh", "/srv/linked"} {
		if e, failed := v.Stat(link); failed != nil || e.Regular || e.Dir {
			t.Errorf("the link %s = %+v, %v, want neither a file nor a folder", link, e, failed)
		}
	}
	h, err := v.Open(evidencetest.Dropped)
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(h)
	if err != nil || string(text) != "#!/bin/sh\nid\nuname -a\n" {
		t.Errorf("%s reads %q, %v", evidencetest.Dropped, text, err)
	}
	if err := h.Close(); err != nil {
		t.Error(err)
	}
	if _, err := v.List("/srv/missing"); err == nil {
		t.Error("a folder that is not there was listed")
	}
	img.Close()
	if after := digest(t, path); after != before {
		t.Errorf("the image was changed: sha256 %s, was %s", after, before)
	}
}

// A volume that holds no known file system, and one that cannot be read, are
// listed with the volumes that can.
func TestOpenListsEveryVolume(t *testing.T) {
	good := evidencetest.Volume(t, "linux")
	img := open(t, evidencetest.Disk(t, good, make([]byte, 1<<20), broken(t), good))
	type state struct {
		name, kind string
		readable   bool
	}
	var got []state
	for _, v := range img.Volumes() {
		got = append(got, state{v.Name, v.Type, v.Readable()})
		if v.Type != "" && !v.Readable() && v.Err == nil {
			t.Errorf("%s cannot be read and does not say why", v.Name)
		}
	}
	want := []state{{"p1", "ext4", true}, {"p2", "", false}, {"p3", "ext4", false}, {"p4", "ext4", true}}
	if !slices.Equal(got, want) {
		t.Errorf("volumes = %+v, want %+v", got, want)
	}
}

func TestOpenRefuses(t *testing.T) {
	text := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(text, bytes.Repeat([]byte("no image\n"), 128), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := volume.Open(text); !errors.Is(err, volume.ErrNoVolume) {
		t.Errorf("a text file: %v, want ErrNoVolume", err)
	}
	if _, err := volume.Open(filepath.Join(t.TempDir(), "missing.img")); err == nil {
		t.Error("a file that is not there was opened")
	}
}

// Many readers of one image read what one reader reads.
func TestVolumeIsReadByManyAtOnce(t *testing.T) {
	img := open(t, evidencetest.Image(t, "linux"))
	v := img.Volumes()[0]
	listed, err := v.List(evidencetest.ImageFolder)
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		h, err := v.Open(evidencetest.ImageFolder + "/" + name)
		if err != nil {
			t.Error(err)
			return ""
		}
		defer func() { _ = h.Close() }()
		sum := sha256.New()
		if _, err := io.Copy(sum, h); err != nil {
			t.Error(err)
		}
		return hex.EncodeToString(sum.Sum(nil))
	}
	want := make([]string, len(listed))
	for i, e := range listed {
		want[i] = read(e.Name)
	}
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			for i, e := range listed {
				if got := read(e.Name); got != want[i] {
					t.Errorf("%s read beside others = %s, want %s", e.Name, got, want[i])
				}
			}
		})
	}
	readers.Wait()
}

// NTFS is read as the other file systems are: without regard to case, with
// the times of its records, and without the files it keeps for itself.
func TestOpenReadsNTFS(t *testing.T) {
	path := evidencetest.Image(t, "windows")
	before := digest(t, path)
	img := open(t, path)
	volumes := img.Volumes()
	if len(volumes) != 1 || volumes[0].Name != "p1" || volumes[0].Type != "ntfs" || !volumes[0].Readable() {
		t.Fatalf("volumes = %+v, want one readable NTFS volume named p1", volumes)
	}
	v := volumes[0]
	root, err := v.List("/")
	if err != nil {
		t.Fatal(err)
	}
	files, own := 0, 0
	for _, e := range root {
		switch {
		case e.Dir:
			t.Errorf("the root lists the folder %s to be walked, and NTFS keeps it for itself", e.Name)
		case e.Regular:
			files++
		default:
			own++
		}
	}
	if files != 8 || own == 0 {
		t.Errorf("the root lists %d files to read and %d of its own, want 8 and $MFT and the rest", files, own)
	}
	e, err := v.Stat("/SVCH.EXE")
	if err != nil {
		t.Fatal(err)
	}
	if !e.Regular || e.Size != 418 || e.Record == "" || e.Modified.Year() < 2026 || e.Created.After(e.Modified) || e.Changed.IsZero() || e.Accessed.IsZero() {
		t.Errorf("svch.exe = %+v", e)
	}
	h, err := v.Open("/svch.exe")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(h)
	if err != nil || len(data) != 418 || string(data[:2]) != "MZ" {
		t.Errorf("svch.exe reads %d bytes, %v", len(data), err)
	}
	if err := h.Close(); err != nil {
		t.Error(err)
	}
	img.Close()
	if after := digest(t, path); after != before {
		t.Errorf("the image was changed: sha256 %s, was %s", after, before)
	}
}

// A collection is two volumes: the files of the host and what the collector wrote.
func TestOpenReadsACollection(t *testing.T) {
	var packed bytes.Buffer
	w := zip.NewWriter(&packed)
	for _, name := range []string{"uac.log", "[root]/etc/hostname", "live_response/ps.txt"} {
		// A member is stored as it is, so that the archive is no smaller than a sector.
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(bytes.Repeat([]byte(name+"\n"), 64)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "uac-web01-linux.zip")
	if err := os.WriteFile(path, packed.Bytes(), 0o400); err != nil {
		t.Fatal(err)
	}
	volumes := open(t, path).Volumes()
	if len(volumes) != 2 || volumes[0].Name != "[root]" || volumes[1].Name != "uac" || !volumes[0].Readable() || !volumes[1].Readable() {
		t.Fatalf("volumes = %+v, want [root] and uac", volumes)
	}
	if e, err := volumes[0].Stat("/etc/hostname"); err != nil || !e.Regular || e.Record != "" {
		t.Errorf("/etc/hostname of the host = %+v, %v", e, err)
	}
	if _, err := volumes[1].Stat("/uac.log"); err != nil {
		t.Errorf("the log of the collector: %v", err)
	}
}

// A logical volume of LVM2 is a volume of the image, named by its group and
// its own name, and the physical volume that holds it is none.
func TestOpenReadsLogicalVolumes(t *testing.T) {
	type state struct {
		name, kind string
		readable   bool
	}
	var got []state
	for _, v := range open(t, evidencetest.Image(t, "lvm")).Volumes() {
		got = append(got, state{v.Name, v.Type, v.Readable()})
		if v.Readable() {
			if e, err := v.Stat("/inside-lv.txt"); err != nil || !e.Regular {
				t.Errorf("%s: /inside-lv.txt = %+v, %v", v.Name, e, err)
			}
		}
	}
	if want := []state{{"vg0/root", "ext4", true}, {"vg0/stripey", "", false}}; !slices.Equal(got, want) {
		t.Errorf("volumes = %+v, want %+v", got, want)
	}
}

// damaged returns the NTFS fixture with the records of the files named wiped.
func damaged(t *testing.T, names ...string) string {
	t.Helper()
	whole := open(t, evidencetest.Image(t, "windows")).Volumes()[0]
	records := make([]int, len(names))
	for i, name := range names {
		e, err := whole.Stat("/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if records[i], err = strconv.Atoi(e.Record); err != nil {
			t.Fatal(err)
		}
	}
	return evidencetest.Written(t, "damaged.img", evidencetest.WithoutRecords(t, evidencetest.Volume(t, "windows"), records...))
}

// A file whose record cannot be read is still listed, by the name its
// folder gives it, and marked; a volume that is whole lists none so.
func TestListNamesWhatCannotBeRead(t *testing.T) {
	gone := []string{"out_20261105_090010.txt", "svch.exe"}
	v := open(t, damaged(t, gone...)).Volumes()[0]
	if !v.Readable() {
		t.Fatalf("the volume cannot be read: %v", v.Err)
	}
	listed, err := v.List("/")
	if err != nil {
		t.Fatal(err)
	}
	var lost []string
	files := 0
	for _, e := range listed {
		if e.Regular {
			files++
		}
		if e.Lost {
			lost = append(lost, e.Name)
			if !e.Regular || e.Dir || e.Record == "" {
				t.Errorf("the lost entry %+v, want a file with its record", e)
			}
			if _, failed := v.Open("/" + e.Name); failed == nil {
				t.Errorf("%s was opened, and its record is wiped", e.Name)
			}
		}
	}
	slices.Sort(lost)
	if files != 8 || !slices.Equal(lost, gone) {
		t.Errorf("the root lists %d files, of which %q are lost; want 8 and %q", files, lost, gone)
	}
	whole, err := open(t, evidencetest.Image(t, "windows")).Volumes()[0].List("/")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range whole {
		if e.Lost {
			t.Errorf("a volume that is whole lists %s as lost", e.Name)
		}
	}
}

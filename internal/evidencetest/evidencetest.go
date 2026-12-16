// Package evidencetest gives tests the evidence fixtures as real folders.
package evidencetest

import (
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

//go:embed all:testdata
var fixtures embed.FS

// List returns the fixture names, sorted.
func List() []string {
	entries, err := fixtures.ReadDir("testdata")
	if err != nil {
		panic(err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

// Copy writes a fixture into a temporary folder and sets each modified time
// from the fixture's manifest, because a checkout does not keep them.
func Copy(tb testing.TB, name string) string {
	tb.Helper()
	times := loadTimes(tb, name)
	entries, err := fixtures.ReadDir(path.Join("testdata", name))
	if err != nil {
		tb.Fatalf("fixture %s: %v", name, err)
	}
	if len(entries) != len(times) {
		tb.Fatalf("fixture %s: %d files, %d manifest entries", name, len(entries), len(times))
	}
	folder := tb.TempDir()
	for _, e := range entries {
		modified, ok := times[e.Name()]
		if !ok {
			tb.Fatalf("fixture %s: %s has no manifest entry", name, e.Name())
		}
		data, err := fs.ReadFile(fixtures, path.Join("testdata", name, e.Name()))
		if err != nil {
			tb.Fatalf("fixture %s: %v", name, err)
		}
		target := filepath.Join(folder, e.Name())
		if err := os.WriteFile(target, data, 0o600); err != nil {
			tb.Fatalf("fixture %s: %v", name, err)
		}
		if err := os.Chtimes(target, modified, modified); err != nil {
			tb.Fatalf("fixture %s: %v", name, err)
		}
	}
	return folder
}

// ImageFolder is the folder of the image fixture linux that holds the files
// of the fixture of the same name. The image fixture windows holds the files
// of the fixture tooling in its root.
const ImageFolder = "/srv/work"

// Dropped and Pulled are two files of the image fixture linux outside ImageFolder.
// Dropped was last changed long before it was made on the volume.
const (
	Dropped = "/home/alice/drop/enum.sh"
	Pulled  = "/home/bob/drop/pull.sh"
)

// Volume returns the bytes of the image fixture of a name. scripts/image.sh
// builds linux, an ext4 volume, and windows, an NTFS volume, each with no
// partition table; lvm is a volume group of gomount's own fixtures.
func Volume(tb testing.TB, name string) []byte {
	tb.Helper()
	packed, err := fixtures.ReadFile(path.Join("testdata", name+".img.gz"))
	if err != nil {
		tb.Fatalf("image fixture %s: %v", name, err)
	}
	unpacked, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		tb.Fatalf("image fixture %s: %v", name, err)
	}
	data, err := io.ReadAll(unpacked)
	if err != nil {
		tb.Fatalf("image fixture %s: %v", name, err)
	}
	return data
}

// Image writes the image fixture of a name into a temporary folder and
// returns where it stands.
func Image(tb testing.TB, name string) string {
	tb.Helper()
	return written(tb, name+".img", Volume(tb, name))
}

// Written writes the bytes of an image into a temporary folder and returns
// where it stands.
func Written(tb testing.TB, name string, data []byte) string {
	tb.Helper()
	return written(tb, name, data)
}

// The sector of a master boot record, and where its parts stand.
const (
	sector     = 512
	tableStart = 446
	entrySize  = 16
	linuxType  = 0x83
	aligned    = 2048
)

// Disk writes a disk with a master boot record and the partitions given, at
// most four, into a temporary folder and returns where it stands.
func Disk(tb testing.TB, partitions ...[]byte) string {
	tb.Helper()
	if len(partitions) > 4 {
		tb.Fatalf("a master boot record holds four partitions, not %d", len(partitions))
	}
	disk := make([]byte, aligned*sector)
	binary.LittleEndian.PutUint32(disk[440:], 0x51094d09)
	disk[510], disk[511] = 0x55, 0xAA
	for i, data := range partitions {
		// A partition begins on a megabyte and is whole sectors.
		start := len(disk) / sector
		disk = append(disk, data...)
		disk = append(disk, make([]byte, (aligned*sector-len(disk)%(aligned*sector))%(aligned*sector))...)
		entry := disk[tableStart+i*entrySize:]
		entry[4] = linuxType
		//nolint:gosec // G115: a fixture is a few megabytes, and its sectors are counted in 32 bits.
		binary.LittleEndian.PutUint32(entry[8:], uint32(start))
		//nolint:gosec // G115: as above.
		binary.LittleEndian.PutUint32(entry[12:], uint32((len(data)+sector-1)/sector))
	}
	return written(tb, "disk.img", disk)
}

// The boot sector of NTFS: where it gives the size of a sector, how many
// make a cluster and the cluster its master file table begins at.
const (
	sectorSizeAt = 11
	clusterAt    = 13
	tableAt      = 48
	recordSize   = 1024
)

// WithoutRecords returns an NTFS volume with records of its master file
// table wiped: the folders still name their files, which cannot be read.
func WithoutRecords(tb testing.TB, volume []byte, records ...int) []byte {
	tb.Helper()
	damaged := bytes.Clone(volume)
	cluster := int(binary.LittleEndian.Uint16(damaged[sectorSizeAt:])) * int(damaged[clusterAt])
	table := int(binary.LittleEndian.Uint64(damaged[tableAt:])) * cluster //nolint:gosec // G115: a fixture is a few megabytes.
	for _, record := range records {
		at := table + record*recordSize
		if at+recordSize > len(damaged) {
			tb.Fatalf("the record %d lies outside the volume", record)
		}
		clear(damaged[at : at+recordSize])
	}
	return damaged
}

func written(tb testing.TB, name string, data []byte) string {
	tb.Helper()
	target := filepath.Join(tb.TempDir(), name)
	if err := os.WriteFile(target, data, 0o400); err != nil {
		tb.Fatalf("image fixture %s: %v", name, err)
	}
	return target
}

func loadTimes(tb testing.TB, name string) map[string]time.Time {
	tb.Helper()
	data, err := fixtures.ReadFile(path.Join("testdata", name+".times.json"))
	if err != nil {
		tb.Fatalf("fixture %s: %v", name, err)
	}
	var times map[string]time.Time
	if err := json.Unmarshal(data, &times); err != nil {
		tb.Fatalf("fixture %s: %v", name, err)
	}
	return times
}

// Portable returns a saved table of files, as CSV, as every machine writes
// it: each whole path becomes <folder> and the name of the file below it, and
// each creation time, which is when the fixture was copied, <created>.
func Portable(tb testing.TB, table, folder string) string {
	tb.Helper()
	records, err := csv.NewReader(strings.NewReader(table)).ReadAll()
	if err != nil || len(records) == 0 {
		tb.Fatalf("the table of files is not CSV with a header: %v", err)
	}
	name, whole := slices.Index(records[0], "name"), slices.Index(records[0], "path")
	if name < 0 || whole < 0 {
		tb.Fatalf("the table of files has the columns %q, want name and path among them", records[0])
	}
	created := slices.Index(records[0], "created")
	for _, r := range records[1:] {
		if want := filepath.Join(folder, filepath.FromSlash(r[name])); r[whole] != want {
			tb.Errorf("the path of %s = %q, want %q", r[name], r[whole], want)
		}
		r[whole] = "<folder>/" + r[name]
		if created >= 0 {
			r[created] = "<created>"
		}
	}
	var out strings.Builder
	w := csv.NewWriter(&out)
	if err := w.WriteAll(records); err != nil {
		tb.Fatalf("the table of files: %v", err)
	}
	return out.String()
}

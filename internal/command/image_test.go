package command

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/get-sybers/slopmop/internal/cli"
	"github.com/get-sybers/slopmop/internal/evidencetest"
	"github.com/get-sybers/slopmop/internal/golden"
)

// imageReport runs the report verb on a folder of an image and returns the
// readout and the output folder, with placeholders for the temporary paths.
func imageReport(t *testing.T, image, folder string, extra ...string) (readout, saved string, err error) {
	t.Helper()
	saved = filepath.Join(t.TempDir(), "out")
	out, err := run(t, append([]string{"-m", image, "-inputdir", folder, "report", "-outdir", saved}, extra...)...)
	return strings.ReplaceAll(strings.ReplaceAll(out, saved, "<out>"), image, "<image>"), saved, err
}

// without leaves out the lines of a readout that begin, after their indent,
// with one of the texts given.
func without(readout string, begins ...string) string {
	var kept []string
	for line := range strings.SplitSeq(readout, "\n") {
		left := strings.TrimLeft(line, " ")
		if !slices.ContainsFunc(begins, func(text string) bool { return strings.HasPrefix(left, text) }) {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// zipped packs the members of a collection, in the order of their names.
func zipped(t *testing.T, members map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, name := range slices.Sorted(maps.Keys(members)) {
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Date(2026, 10, 22, 9, 30, 0, 0, time.UTC)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(members[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func digestOf(t *testing.T, path string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(readFile(t, path)))
	return hex.EncodeToString(sum[:])
}

// A folder of an image gives the report that the same files give when they
// are copied out with their times, and the image is as it was.
func TestReportOfAnImageIsThatOfItsFiles(t *testing.T) {
	for _, tt := range []struct {
		image, files, folder, volumes string
	}{
		{"linux", "linux", evidencetest.ImageFolder, "disk ext4"},
		{"windows", "tooling", "/", "p1 ntfs"},
	} {
		t.Run(tt.image, func(t *testing.T) {
			image := evidencetest.Image(t, tt.image)
			before := digestOf(t, image)
			got, saved, err := imageReport(t, image, tt.folder)
			if err != nil {
				t.Fatal(err)
			}
			if after := digestOf(t, image); after != before {
				t.Errorf("the image was changed: sha256 %s, was %s", after, before)
			}
			// The copy lies where the image holds the files, each last modified when the image says.
			base := evidencetest.Copy(t, tt.files)
			if tt.folder != "/" {
				copied := filepath.Join(t.TempDir(), filepath.FromSlash(tt.folder))
				if err := os.MkdirAll(filepath.Dir(copied), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(base, copied); err != nil {
					t.Fatal(err)
				}
				base = strings.TrimSuffix(copied, filepath.FromSlash(tt.folder))
			}
			for _, row := range rows(t, filepath.Join(saved, "files.csv")) {
				name, _ := row["name"].(string)
				stamp, _ := row["modified"].(string)
				modified, err := time.Parse(time.RFC3339, stamp)
				if err != nil {
					t.Fatalf("%s was modified at %q: %v", name, stamp, err)
				}
				if err := os.Chtimes(filepath.Join(base, filepath.FromSlash(name)), modified, modified); err != nil {
					t.Fatal(err)
				}
			}
			want, folderSaved := report(t, base)
			if !strings.HasPrefix(got, "slopmop report   <image> "+tt.folder+"\n") {
				t.Errorf("the report of the image begins %q", strings.SplitN(got, "\n", 2)[0])
			}
			if !regexp.MustCompile(`(?m)^  volumes +1 +` + tt.volumes + `$`).MatchString(got) {
				t.Error("the summary does not say which volume was read")
			}
			if ofImage, ofFolder := without(got, "slopmop report", "volumes "), without(want, "slopmop report"); ofImage != ofFolder {
				t.Errorf("the report of the image is not that of its files\n--- image\n%s\n--- folder\n%s", ofImage, ofFolder)
			}
			for _, name := range []string{"findings.csv", "findings.json", "targeted.json", "exposure.csv", "trace.json"} {
				if readFile(t, filepath.Join(saved, name)) != readFile(t, filepath.Join(folderSaved, name)) {
					t.Errorf("%s of the image is not that of its files", name)
				}
			}
			if tt.image == "linux" {
				golden.Check(t, "image-files-csv", []byte(strings.ReplaceAll(readFile(t, filepath.Join(saved, "files.csv")), image, "<image>")))
			}
		})
	}
}

// A file that was brought to a volume is placed in the timeline when it
// landed there, and the table of files keeps both of its times.
func TestReportPlacesADroppedFileWhenItLanded(t *testing.T) {
	_, saved, err := imageReport(t, evidencetest.Image(t, "linux"), "/home/*/drop")
	if err != nil {
		t.Fatal(err)
	}
	dropped, pulled := strings.TrimPrefix(evidencetest.Dropped, "/"), strings.TrimPrefix(evidencetest.Pulled, "/")
	steps := rows(t, filepath.Join(saved, "trace.json"))
	if len(steps) != 2 || steps[0]["name"] != dropped || steps[0]["time"] != "2026-10-22T09:40:00Z" ||
		steps[1]["name"] != pulled || steps[1]["time"] != "2026-10-22T09:45:00Z" {
		t.Errorf("the timeline = %v, want %s at 09:40 and then %s at 09:45", steps, dropped, pulled)
	}
	file := find(t, rows(t, filepath.Join(saved, "files.csv")), map[string]string{"name": dropped})
	for key, want := range map[string]string{
		"path": evidencetest.Dropped, "modified": "2025-03-01T08:00:00Z", "created": "2026-10-22T09:40:00Z",
		"changed": "2025-03-01T08:00:00Z", "accessed": "2025-03-01T08:00:00Z", "volume": "disk",
	} {
		if file[key] != want {
			t.Errorf("%s of %s = %v, want %s", key, dropped, file[key], want)
		}
	}
	if file["record"] == nil || file["image"] == nil {
		t.Errorf("the file does not say where it lies: %v", file)
	}
}

// A volume that cannot be read is named in the summary and fails the
// command after the report of the rest is printed and saved.
func TestReportReadsTheRestOfABrokenImage(t *testing.T) {
	good := evidencetest.Volume(t, "linux")
	bad := bytes.Clone(good)
	clear(bad[2048:4096])
	disk := evidencetest.Disk(t, good, make([]byte, 1<<20), bad)
	readout, saved, err := imageReport(t, disk, evidencetest.ImageFolder, "summary")
	if err == nil || errors.Is(err, cli.ErrUsage) || !strings.Contains(err.Error(), "1 volume(s) not read: p3 ext4: ") {
		t.Errorf("error = %v, want one that names the volume p3", err)
	}
	for _, want := range []string{"  files       14  ", "  volumes     1   p1 ext4, p2 not read: no file system is recognised, p3 ext4 not read: "} {
		if !strings.Contains(readout, want) {
			t.Errorf("the readout lacks %q:\n%s", want, readout)
		}
	}
	if table := rows(t, filepath.Join(saved, "files.csv")); len(table) != 14 || table[0]["volume"] != "p1" {
		t.Errorf("files.csv holds %d files, the first of the volume %v; want 14 of p1", len(table), table[0]["volume"])
	}
	// A disk with nothing but an unknown volume beside the good one is no failure.
	if _, _, err := imageReport(t, evidencetest.Disk(t, good, make([]byte, 1<<20)), evidencetest.ImageFolder, "summary"); err != nil {
		t.Errorf("a volume with no known file system failed the command: %v", err)
	}
}

// A volume whose folders name files that cannot be read gives the report of
// the rest, lists those files as unreadable, and fails the command after it.
func TestReportNamesAVolumeReadInPart(t *testing.T) {
	_, whole, err := imageReport(t, evidencetest.Image(t, "windows"), "/", "summary")
	if err != nil {
		t.Fatal(err)
	}
	gone := map[string]bool{"out_20261105_090010.txt": true, "svch.exe": true}
	var records []int
	for _, row := range rows(t, filepath.Join(whole, "files.csv")) {
		if name, _ := row["name"].(string); gone[name] {
			text, _ := row["record"].(string)
			record, failed := strconv.Atoi(text)
			if failed != nil {
				t.Fatal(failed)
			}
			records = append(records, record)
		}
	}
	image := evidencetest.Written(t, "damaged.img", evidencetest.WithoutRecords(t, evidencetest.Volume(t, "windows"), records...))
	readout, saved, err := imageReport(t, image, "/", "summary")
	const want = "1 volume(s) read in part, with entries their folders name that cannot be read: p1 ntfs: 2"
	if err == nil || errors.Is(err, cli.ErrUsage) || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want one containing %q", err, want)
	}
	for _, line := range []string{"  files       8   ", "p1 ntfs with 2 of its entries not read"} {
		if !strings.Contains(readout, line) {
			t.Errorf("the readout lacks %q:\n%s", line, readout)
		}
	}
	for _, row := range rows(t, filepath.Join(saved, "files.csv")) {
		name, _ := row["name"].(string)
		if unreadable := row["note"] == "unreadable"; unreadable != gone[name] {
			t.Errorf("%s has the note %v", name, row["note"])
		}
	}
}

func TestReportOfAnImageFails(t *testing.T) {
	image := evidencetest.Image(t, "linux")
	text := filepath.Join(t.TempDir(), "notes.bin")
	if err := os.WriteFile(text, bytes.Repeat([]byte("no image\n"), 128), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		args  []string
		usage bool
		want  string
	}{
		{"no folder", []string{"-m", image, "report"}, true, "report needs -inputdir <folder>"},
		{"an image without a value", []string{"report", "-inputdir", "/", "-m"}, true, "-m needs a value <image>"},
		{"an image twice", []string{"-m", image, "-m", image, "-inputdir", "/", "report"}, true, "-m given more than once"},
		{"a pattern that is none", []string{"-m", image, "-inputdir", "/home/[ab", "report"}, true, "-inputdir names no folders of an image"},
		{"a missing image", []string{"-m", image + ".missing", "-inputdir", "/", "report"}, false, "not an image"},
		{"a file that is no image", []string{"-m", text, "-inputdir", "/", "report"}, false, "not an image: no partition, file system or collection is recognised in it"},
		{"a folder the image lacks", []string{"-m", image, "-inputdir", "/srv/missing", "report"}, false, "not a folder: no volume of the image holds /srv/missing (volumes: disk ext4 without the folder)"},
		{"a file for a folder", []string{"-m", image, "-inputdir", evidencetest.Dropped, "report"}, false, "not a folder"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := run(t, tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.want) || errors.Is(err, cli.ErrUsage) != tt.usage {
				t.Errorf("error = %v, want one containing %q (usage error: %t)", err, tt.want, tt.usage)
			}
			if out != "" {
				t.Errorf("output on failure: %q", out)
			}
		})
	}
}

// The output folder of an image is named after the image and made where the
// command runs, never beside or in the image.
func TestReportOfAnImageIsSavedWhereTheCommandRuns(t *testing.T) {
	image := evidencetest.Image(t, "linux")
	work := t.TempDir()
	var out bytes.Buffer
	app, err := NewApp("slopmop", Env{Stdout: &out, WorkDir: work})
	if err != nil {
		t.Fatal(err)
	}
	if err = app.Run([]string{"-m", image, "-inputdir", evidencetest.ImageFolder, "report", "summary"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(work, "slopmop-linux.img", "report.txt")); err != nil {
		t.Errorf("no report in the folder named after the image: %v", err)
	}
	if beside, err := os.ReadDir(filepath.Dir(image)); err != nil || len(beside) != 1 {
		t.Errorf("the folder of the image holds %d entries after the run (%v), want the image alone", len(beside), err)
	}
}

// An intent is read from the path a file has in its volume, whatever folder
// of the image the run names.
func TestReportOfAnImageReadsIntents(t *testing.T) {
	members := map[string]string{
		"uac.log": "UAC 3.1.0\n" + strings.Repeat("collected a file\n", 64),
		"[root]/home/svc/tasks/t7/i3/20261022_090000_recon.sh":            "#!/bin/sh\nid\n",
		"[root]/home/svc/tasks/t7/i3/cmd-output/20261022_090010_id.txt":   "uid=0(root) gid=0(root)\n",
		"[root]/home/svc/tasks/t7/i4/20261022_091000_persist.sh":          "#!/bin/sh\ncrontab -l\n",
		"[root]/home/svc/tasks/t7/i4/cmd-output/20261022_091010_cron.txt": "no crontab for svc\n",
		"[root]/home/svc/.bash_history":                                   "id\n",
	}
	archive := filepath.Join(t.TempDir(), "uac-host.zip")
	if err := os.WriteFile(archive, zipped(t, members), 0o400); err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{"/home/svc/tasks", "/home/svc/tasks/t7/i*", "[root]:/"} {
		t.Run(folder, func(t *testing.T) {
			_, saved, err := imageReport(t, archive, folder)
			if err != nil {
				t.Fatal(err)
			}
			table := rows(t, filepath.Join(saved, "intents.csv"))
			if len(table) != 2 || table[0]["intent"] != "i3" || table[1]["intent"] != "i4" || table[0]["task"] != "t7" {
				t.Errorf("intents = %v, want i3 and i4 of the task t7", table)
			}
		})
	}
}

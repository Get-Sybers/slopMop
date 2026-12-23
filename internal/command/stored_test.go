package command

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/get-sybers/slopmop/internal/evidencetest"
)

// query reads the saved database of a run: each row as its columns, with "|"
// between two, and "-" for a column that holds nothing.
func query(t *testing.T, saved, text string, args ...any) []string {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(saved, "knowledge.db"))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(text, args...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closed := errors.Join(rows.Close(), db.Close()); closed != nil {
			t.Error(closed)
		}
	})
	columns, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		cells, into := make([]sql.NullString, len(columns)), make([]any, len(columns))
		for i := range cells {
			into[i] = &cells[i]
		}
		if err := rows.Scan(into...); err != nil {
			t.Fatal(err)
		}
		row := make([]string, len(cells))
		for i, c := range cells {
			if row[i] = "-"; c.Valid {
				row[i] = c.String
			}
		}
		out = append(out, strings.Join(row, "|"))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// The database of a run holds each intent the paths name, with its number,
// its task and the frameworks whose form its identifier has, and names the
// intent of each file: of ARTEX, of Cairn and of both.
func TestReportKeepsTheIntentsInItsDatabase(t *testing.T) {
	_, saved := report(t, forms(t), "summary")
	got := query(t, saved, `SELECT id, number, forms, files FROM intents ORDER BY number, id`)
	want := []string{"i0007|7|-|1", "i7|7|ARTEX|1", "i014|14|Cairn|1", "i292|292|ARTEX, Cairn|1"}
	for i, row := range want {
		want[i] = strings.ReplaceAll(row, "|-|", "||")
	}
	if !slices.Equal(got, want) {
		t.Errorf("the intents of the database are %q, want %q", got, want)
	}
	held := query(t, saved, `SELECT intent, path FROM files WHERE intent IS NOT NULL ORDER BY path`)
	if want := []string{
		"i0007|i0007/20261022_092000_evade.sh", "i292|i292_20261022_091500_persist.sh",
		"i7|i7_20261022_090500_creds.sh", "i014|var/www/html/i014_20261022_091000_privesc.sh",
	}; !slices.Equal(held, want) {
		t.Errorf("the files of the intents are %q, want %q", held, want)
	}
	// The table of intents and the database say the same of each intent.
	listed := rows(t, filepath.Join(saved, "intents.csv"))
	if len(listed) != len(got) {
		t.Errorf("intents.csv lists %d intents and the database %d", len(listed), len(got))
	}
	for _, row := range listed {
		id, form := row["intent"].(string), ""
		if text, ok := row["form"].(string); ok {
			form = text
		}
		if in := query(t, saved, `SELECT forms FROM intents WHERE id = ?`, id); len(in) != 1 || in[0] != form {
			t.Errorf("%s has the form %q in intents.csv and %q in the database", id, form, in)
		}
	}

	_, saved = report(t, artex(t), "summary")
	tasks := query(t, saved, `SELECT id, task, forms FROM intents ORDER BY number`)
	if len(tasks) == 0 {
		t.Fatal("the database of an ARTEX run holds no intent")
	}
	for _, row := range tasks {
		if cells := strings.Split(row, "|"); !strings.Contains(cells[2], "ARTEX") {
			t.Errorf("the intent %s of a run folder has the forms %q, want ARTEX among them", cells[0], cells[2])
		}
	}
	if under := query(t, saved, `SELECT COUNT(*) FROM intents WHERE task <> ''`); under[0] == "0" {
		t.Errorf("no intent of the run folders has its task: %q", tasks)
	}
}

// The database holds what the saved tables are made from: every file, and
// every indicator the findings list, each once for each place it stands.
func TestDatabaseHoldsWhatTheReportLists(t *testing.T) {
	for _, name := range []string{"linux", "weblog", "nemesiis"} {
		t.Run(name, func(t *testing.T) {
			_, saved := report(t, evidencetest.Copy(t, name), "summary")
			var paths []string
			for _, row := range rows(t, filepath.Join(saved, "files.csv")) {
				paths = append(paths, row["name"].(string))
			}
			slices.Sort(paths)
			if got := query(t, saved, `SELECT path FROM files ORDER BY path`); !slices.Equal(got, paths) {
				t.Errorf("the database holds the files %q, and files.csv %q", got, paths)
			}
			if steps := query(t, saved, `SELECT COUNT(DISTINCT step), MIN(step), MAX(step) FROM files`); steps[0] != strings.Repeat(strconv.Itoa(len(paths))+"|", 1)+"1|"+strconv.Itoa(len(paths)) {
				t.Errorf("the steps of %d files are %q", len(paths), steps)
			}
			var listed []string
			for _, row := range rows(t, filepath.Join(saved, "findings.json")) {
				if value, ok := row["indicator"].(string); ok {
					listed = append(listed, row["finding"].(string)+"|"+value)
				}
			}
			slices.Sort(listed)
			held := query(t, saved, `SELECT DISTINCT type, value FROM indicators`)
			slices.Sort(held)
			if len(held) == 0 || !slices.Equal(held, listed) {
				t.Errorf("the database holds the indicators %q, and the findings list %q", held, listed)
			}
			if name == "linux" {
				if secrets := query(t, saved, `SELECT COUNT(*) FROM exposures WHERE kind = 'password'`); secrets[0] == "0" {
					t.Error("the database holds no password of a folder that exposes some")
				}
			}
		})
	}
}

// A run that holds no text, and opens a file again each time it needs one,
// saves what a run that holds every text saves, byte for byte: of a folder,
// and of a folder of an image.
func TestReportIsTheSameWhateverTextItHolds(t *testing.T) {
	saved := func(t *testing.T, texts int64, source ...string) map[string]string {
		t.Helper()
		var out bytes.Buffer
		dir := filepath.Join(t.TempDir(), "out")
		app, err := NewApp("slopmop", Env{Stdout: &out, WorkDir: t.TempDir(), Texts: texts})
		if err != nil {
			t.Fatal(err)
		}
		if err = app.Run(append(source, "report", "-outdir", dir)); err != nil {
			t.Fatal(err)
		}
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		held := map[string]string{"the readout": strings.ReplaceAll(out.String(), dir, "<out>")}
		for _, f := range files {
			held[f.Name()] = readFile(t, filepath.Join(dir, f.Name()))
		}
		return held
	}
	sources := map[string]func(t *testing.T) []string{
		"an image": func(t *testing.T) []string {
			return []string{"-m", evidencetest.Image(t, "linux"), "-inputdir", evidencetest.ImageFolder}
		},
	}
	for _, name := range []string{"bash", "entra", "linux", "tooling", "weblog", "nemesiis"} {
		sources[name] = func(t *testing.T) []string { return []string{"-inputdir", evidencetest.Copy(t, name)} }
	}
	for name, source := range sources {
		t.Run(name, func(t *testing.T) {
			from := source(t)
			every, none := saved(t, 0, from...), saved(t, -1, from...)
			if len(every) != 13 || len(none) != len(every) {
				t.Fatalf("%d files with every text held and %d with none, want 13 with the readout", len(every), len(none))
			}
			for file, body := range every {
				if none[file] != body {
					t.Errorf("%s differs when no text is held", file)
				}
			}
		})
	}
}

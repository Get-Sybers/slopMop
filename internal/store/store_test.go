package store

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func opened(t *testing.T, name string) *DB {
	t.Helper()
	d, err := Open(filepath.Join(t.TempDir(), name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return d
}

// inMemory is a database held in memory, closed when the test ends.
func inMemory(t *testing.T) *DB {
	t.Helper()
	d, err := OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return d
}

func write(t *testing.T, d *DB, held ...Held) {
	t.Helper()
	w, err := d.Writer()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range held {
		w.Add(h)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// What a file holds is read back as it was written, in the order it was
// found, whatever the name of the database holds.
func TestWriterKeepsWhatAFileHolds(t *testing.T) {
	at := time.Date(2026, 9, 8, 3, 10, 5, 123456789, time.UTC)
	one := Held{
		File: 2,
		Indicators: []Indicator{
			{Type: "IPv4", Value: "203.0.113.9", Start: 7, Line: 1, First: at, Last: at.Add(time.Hour)},
			{Type: "Domain", Value: "corp.example", Start: 40, Line: 2, Dollar: true},
			{Type: "Domain", Value: "Microsoft.NET", Start: 90, Line: 3, InPath: true},
			{Type: "URL", Value: "http://a\x00b/\u2028é", Start: 120},
		},
		Exposures: []Exposure{
			{Kind: "password", Value: "Winter2026", Account: "svc", Form: "password", Service: "db01", Line: 4},
			{Kind: "username", Value: "svc", Line: 9},
			{Kind: "username", Value: "bob", Line: 4},
		},
	}
	for _, name := range names("run.db", "a b#%&'.db") {
		t.Run(name, func(t *testing.T) {
			d := opened(t, name)
			write(t, d, one, Held{File: 1}, Held{File: 3, Indicators: []Indicator{{Type: "IPv4", Value: "203.0.113.9"}}})
			var got []Indicator
			if err := d.Indicators(2, func(m Indicator) { got = append(got, m) }); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, one.Indicators) {
				t.Errorf("the indicators of the file are %+v, want %+v", got, one.Indicators)
			}
			held, err := d.Exposures(2)
			if err != nil || !reflect.DeepEqual(held, one.Exposures) {
				t.Errorf("the exposed values of the file are %+v (%v), want %+v", held, err, one.Exposures)
			}
			on, err := d.ExposuresOn(2, 4, 8)
			if want := []Exposure{one.Exposures[0], one.Exposures[2]}; err != nil || !reflect.DeepEqual(on, want) {
				t.Errorf("on the lines 4 to 8 the file holds %+v (%v), want %+v", on, err, want)
			}
			if none, failed := d.Exposures(1); failed != nil || none != nil {
				t.Errorf("a file that holds nothing gives %+v (%v)", none, failed)
			}
			values, err := d.Values(2, "Domain")
			if want := []string{"corp.example", "Microsoft.NET"}; err != nil || !slices.Equal(values, want) {
				t.Errorf("the domains of the file are %q (%v), want %q", values, err, want)
			}
			counts, err := d.Counts()
			if want := []Count{{"Domain", 2}, {"IPv4", 1}, {"URL", 1}}; err != nil || !reflect.DeepEqual(counts, want) {
				t.Errorf("the counts are %+v (%v), want %+v", counts, err, want)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(dbPath(t, d)), name)); err != nil {
				t.Errorf("the database is not the file named: %v", err)
			}
		})
	}
}

// names adds to some file names one that holds a question mark, which ends
// the path of an address, where the system lets a file name hold one:
// Windows does not.
func names(every ...string) []string {
	if runtime.GOOS == "windows" {
		return every
	}
	return append(every, "a ?b#.db")
}

// dbPath is where SQLite says the database of a run is.
func dbPath(t *testing.T, d *DB) string {
	t.Helper()
	var seq int
	var name, file string
	if err := d.db.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &file); err != nil {
		t.Fatal(err)
	}
	return file
}

// The different values come by type and then by value, as Go orders
// strings, each with every place it stands.
func TestEachValueOrdersAsBytesDo(t *testing.T) {
	values := []string{"b", "B", "a\x00z", "a", "é", "~", "a b", "10.0.0.9", "10.0.0.10", "\u2028", ""}
	var held []Held
	for i, v := range values {
		held = append(held, Held{File: int64(len(values) - i), Indicators: []Indicator{
			{Type: "URL", Value: v}, {Type: "Domain", Value: v}, {Type: "URL", Value: "shared"},
		}})
	}
	d := opened(t, "run.db")
	write(t, d, held...)
	type seen struct{ typ, value string }
	var got []seen
	shared := 0
	err := d.EachValue(func(typ, value string, in []Holding) error {
		got = append(got, seen{typ, value})
		if value == "shared" {
			shared = len(in)
			if !slices.IsSortedFunc(in, func(a, b Holding) int { return int(a.File - b.File) }) {
				t.Errorf("the places of a value are not in the order of the files: %+v", in)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var want []seen
	for _, typ := range []string{"Domain", "URL"} {
		sorted := slices.Clone(values)
		if typ == "URL" {
			sorted = append(sorted, "shared")
		}
		slices.Sort(sorted)
		for _, v := range sorted {
			want = append(want, seen{typ, v})
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the values come as %q, want %q", got, want)
	}
	if shared != len(values) {
		t.Errorf("a value of %d files stands in %d places", len(values), shared)
	}
}

// Files hand over what they hold from many goroutines at once, and every
// row is kept.
func TestWriterTakesFromManyGoroutines(t *testing.T) {
	d := opened(t, "run.db")
	w, err := d.Writer()
	if err != nil {
		t.Fatal(err)
	}
	const files, each = 200, 157
	var all sync.WaitGroup
	for f := range files {
		all.Go(func() {
			h := Held{File: int64(f + 1)}
			for i := range each {
				h.Indicators = append(h.Indicators, Indicator{Type: "IPv4", Value: strings.Repeat("9", i%7+1), Start: i})
				h.Exposures = append(h.Exposures, Exposure{Kind: "ip", Value: strings.Repeat("9", i%7+1), Line: i})
			}
			w.Add(h)
		})
	}
	all.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"indicators", "exposures"} {
		var n int
		if err := d.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil || n != files*each {
			t.Errorf("%s holds %d rows (%v), want %d", table, n, err, files*each)
		}
	}
	n := 0
	if err := d.Indicators(files, func(m Indicator) {
		if m.Start != n {
			t.Fatalf("indicator %d of the last file stands at %d", n, m.Start)
		}
		n++
	}); err != nil || n != each {
		t.Errorf("the last file gives %d indicators (%v), want %d", n, err, each)
	}
}

// The files and the intents of a run are recorded as the timeline has them.
func TestFilesAndIntentsAreRecorded(t *testing.T) {
	d := opened(t, "run.db")
	made := time.Date(2026, 10, 22, 9, 0, 0, 0, time.UTC)
	files := []File{
		{ID: 1, Path: "tasks/7/i42/run.sh", Role: "script", SHA256: "ab", Size: 10, Lines: 2, Step: 2, Time: made, Intent: "i42"},
		{ID: 2, Path: "u_ex.log", Role: "output", Note: "", Log: "w3c", Step: 1},
	}
	intents := []Intent{
		{ID: "i42", Task: "7", Forms: []string{"ARTEX"}, First: made, Last: made.Add(time.Minute), Files: 1, Requests: 3},
		{ID: "i014", Forms: []string{"Cairn"}, Files: 2},
		{ID: "i292", Forms: []string{"ARTEX", "Cairn"}},
	}
	if err := d.SetFiles(files); err != nil {
		t.Fatal(err)
	}
	if err := d.SetIntents(intents); err != nil {
		t.Fatal(err)
	}
	rows, err := d.db.Query(`SELECT i.id, i.number, i.forms, i.first, COUNT(f.id) FROM intents i LEFT JOIN files f ON f.intent = i.id GROUP BY i.id ORDER BY i.number`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rows.Close(); err != nil {
			t.Error(err)
		}
	})
	var got []string
	for rows.Next() {
		var id, forms string
		var number, held int
		var first *string
		if err := rows.Scan(&id, &number, &forms, &first, &held); err != nil {
			t.Fatal(err)
		}
		at := "-"
		if first != nil {
			at = *first
		}
		got = append(got, strings.Join([]string{id, forms, at}, "|")+"|"+strings.Repeat("f", held)+"|"+strings.Repeat("n", number/14))
	}
	want := []string{"i014|Cairn|-||n", "i42|ARTEX|2026-10-22T09:00:00Z|f|nnn", "i292|ARTEX, Cairn|-||" + strings.Repeat("n", 20)}
	if err := rows.Err(); err != nil || !slices.Equal(got, want) {
		t.Errorf("the intents are %q (%v), want %q", got, err, want)
	}
	if err := d.SetFiles(files); err == nil {
		t.Error("a file recorded twice is taken")
	}
}

// A database is made only in a file that holds none.
func TestOpenRefusesAFileThatHoldsSomething(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := Open(path)
	if err != nil {
		t.Fatalf("an empty file is not taken: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if again, err := Open(path); err == nil {
		t.Errorf("a file that holds a database is taken for a new one (closed: %v)", again.Close())
	}
	if err := os.WriteFile(path, []byte("not a database, and longer than a header of one is"), 0o600); err != nil {
		t.Fatal(err)
	}
	if other, err := Open(path); err == nil {
		t.Errorf("a file that holds something else is taken for a new database (closed: %v)", other.Close())
	}
}

// A database packed into a file is the same file, byte for byte, whatever
// order the files handed over what they hold in.
func TestPackGivesTheSameFileForTheSameRows(t *testing.T) {
	var held []Held
	for f := range 300 {
		h := Held{File: int64(f + 1)}
		for i := range 40 + f%17 {
			h.Indicators = append(h.Indicators, Indicator{Type: []string{"IPv4", "URL", "Domain"}[i%3], Value: strings.Repeat("v", (f*7+i)%23+1), Start: i, Line: i})
			h.Exposures = append(h.Exposures, Exposure{Kind: "ip", Value: strings.Repeat("9", (f+i)%11+1), Line: i})
		}
		held = append(held, h)
	}
	packed := func(order []Held, memory bool) string {
		d := opened(t, "run.db")
		if memory {
			d = inMemory(t)
		}
		write(t, d, order...)
		if err := d.SetFiles([]File{{ID: 1, Path: "a"}, {ID: 2, Path: "b"}}); err != nil {
			t.Fatal(err)
		}
		var body []byte
		for _, name := range names("packed #%.db") {
			into := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(into, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := d.Pack(into); err != nil {
				t.Fatal(err)
			}
			again, err := os.ReadFile(into)
			if err != nil || len(again) == 0 || body != nil && !bytes.Equal(again, body) {
				t.Fatalf("%s: the packed database holds %d bytes (%v), and not what it held packed before", name, len(again), err)
			}
			body = again
		}
		return string(body)
	}
	turned := slices.Clone(held)
	slices.Reverse(turned)
	inOrder := packed(held, false)
	if packed(turned, false) != inOrder {
		t.Error("the packed database differs with the order the files were written in")
	}
	if packed(turned, true) != inOrder {
		t.Error("the packed database differs when the run held it in memory")
	}
}

// A database in memory holds what a database in a file holds.
func TestOpenMemoryKeepsWhatAFileHolds(t *testing.T) {
	d := inMemory(t)
	write(t, d, Held{File: 1, Indicators: []Indicator{{Type: "IPv4", Value: "10.0.0.1"}, {Type: "IPv4", Value: "10.0.0.2"}}})
	if counts, err := d.Counts(); err != nil || !reflect.DeepEqual(counts, []Count{{"IPv4", 2}}) {
		t.Errorf("the counts are %+v (%v)", counts, err)
	}
	n := 0
	if err := d.EachValue(func(string, string, []Holding) error { n++; return nil }); err != nil || n != 2 {
		t.Errorf("%d values come (%v), want 2", n, err)
	}
}

// Package store keeps what a run reads from the evidence in a SQLite
// database, so that no more of it is held in memory than one file gives:
// the files, the intents, each indicator and each exposed value.
package store

import (
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // the driver registers itself as "sqlite"
)

//go:embed schema.sql
var schema string

// The settings of every connection: the database is written once, by one
// run, so nothing is kept to undo a write, and nothing is written beside it.
const pragmas = "_pragma=journal_mode(OFF)&_pragma=synchronous(OFF)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-32768)"

// readers is how many connections read at once when the writing is done.
const readers = 4

// DB is the database of one run.
type DB struct {
	db *sql.DB
	// The statements of the readers, prepared once.
	indicators, exposures, between, values *sql.Stmt
}

// Open makes the database in the file at path, which is new or empty.
func Open(path string) (*DB, error) {
	whole, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return open(address(whole), readers)
}

// OpenMemory makes a database that is held in memory and in no file, for a
// run that has nowhere to write one.
func OpenMemory() (*DB, error) {
	// A database in memory is that of one connection.
	return open("file::memory:", 1)
}

func open(at string, connections int) (*DB, error) {
	db, err := sql.Open("sqlite", at+"?"+pragmas)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	db.SetMaxOpenConns(connections)
	d := &DB{db: db}
	if _, err = db.Exec(schema); err != nil {
		return nil, errors.Join(fmt.Errorf("store: %w", err), db.Close())
	}
	for query, into := range map[string]**sql.Stmt{
		`SELECT type, value, start, line, flags, first, last FROM indicators WHERE file = ? ORDER BY seq`: &d.indicators,
		`SELECT kind, value, account, form, service, line FROM exposures WHERE file = ? ORDER BY seq`:     &d.exposures,
		`SELECT kind, value, account, form, service, line FROM exposures
			WHERE file = ? AND line BETWEEN ? AND ? ORDER BY seq`: &d.between,
		`SELECT value FROM indicators WHERE file = ? AND type = ? ORDER BY seq`: &d.values,
	} {
		if *into, err = db.Prepare(query); err != nil {
			return nil, errors.Join(fmt.Errorf("store: %w", err), db.Close())
		}
	}
	return d, nil
}

// Pack writes the database whole into the file at path, which is new or
// empty: every table in the order of its rows, so that the file is the
// same for the same rows, in whatever order they were written.
func (d *DB) Pack(path string) error {
	whole, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if _, err = d.db.Exec(`VACUUM INTO ?`, whole); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// address writes a whole path as the address SQLite opens, with every
// character that an address reads otherwise escaped.
func address(whole string) string {
	slashed := filepath.ToSlash(whole)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return (&url.URL{Scheme: "file", Path: slashed}).String()
}

// Close ends the use of the database and leaves its file.
func (d *DB) Close() error {
	if err := d.db.Close(); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// Indicator is one indicator of a file, where it stands there.
type Indicator struct {
	Type, Value string
	Start, Line int
	// Dollar marks a value that follows a '$' in its file, and InPath one
	// that is an element of a Windows path there.
	Dollar, InPath bool
	// First and Last are when the requests of a log hold it; any other file gives none.
	First, Last time.Time
}

// Exposure is one value a file holds that an attacker can use, on one line.
type Exposure struct {
	Kind, Value, Account, Form, Service string
	Line                                int
}

// Held is what one file holds: its place among the files, from 1, and its
// indicators and exposed values in the order they were found.
type Held struct {
	File       int64
	Indicators []Indicator
	Exposures  []Exposure
}

// File is one file of the evidence as the timeline places it.
type File struct {
	ID                            int64
	Path, Role, SHA256, Note, Log string
	Size                          int64
	Lines, Step                   int
	Time                          time.Time
	Intent                        string
}

// Intent is one intent the paths of the files name.
type Intent struct {
	ID, Task        string
	Forms           []string
	First, Last     time.Time
	Files, Requests int
}

const (
	flagDollar = 1 << iota
	flagInPath
)

// stamp writes an instant as the database holds it: in UTC, to the
// nanosecond, and as nothing where there is none.
func stamp(at time.Time) any {
	if at.IsZero() {
		return nil
	}
	return at.UTC().Format(time.RFC3339Nano)
}

// instant reads back what stamp wrote.
func instant(text sql.NullString) (time.Time, error) {
	if !text.Valid {
		return time.Time{}, nil
	}
	at, err := time.Parse(time.RFC3339Nano, text.String)
	if err != nil {
		return time.Time{}, fmt.Errorf("store: %w", err)
	}
	return at, nil
}

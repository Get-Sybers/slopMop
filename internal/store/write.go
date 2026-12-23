package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// many is how many rows one statement writes: a file gives its rows together.
const many = 64

// Writer takes what each file holds as the file is read, from any
// goroutine, and writes it on one, in one transaction.
type Writer struct {
	in   chan Held
	done chan error
}

// Writer begins the writing of what the files hold.
func (d *DB) Writer() (*Writer, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	w := &Writer{in: make(chan Held, many), done: make(chan error, 1)}
	go w.run(tx)
	return w, nil
}

// Add hands over what one file holds; the writer has it when Add returns.
func (w *Writer) Add(h Held) {
	w.in <- h
}

// Close writes what is left and ends the transaction. A failure of any
// write is returned here, and nothing of the transaction is then kept.
func (w *Writer) Close() error {
	close(w.in)
	return <-w.done
}

// table is the statements that write the rows of one table.
type table struct {
	columns  int
	one, all *sql.Stmt
}

func prepare(tx *sql.Tx, name string, columns int) (table, error) {
	row := "(" + strings.TrimSuffix(strings.Repeat("?,", columns), ",") + ")"
	insert := "INSERT INTO " + name + " VALUES "
	one, err := tx.Prepare(insert + row)
	if err != nil {
		return table{}, err
	}
	all, err := tx.Prepare(insert + strings.TrimSuffix(strings.Repeat(row+",", many), ","))
	return table{columns: columns, one: one, all: all}, err
}

// write writes n rows, as many at a time as a statement takes; row adds the
// values of one row.
func (t table) write(n int, row func(i int, to []any) []any) error {
	args := make([]any, 0, min(n, many)*t.columns)
	for i := 0; i < n; {
		stmt, rows := t.one, 1
		if n-i >= many {
			stmt, rows = t.all, many
		}
		args = args[:0]
		for range rows {
			args = row(i, args)
			i++
		}
		if _, err := stmt.Exec(args...); err != nil {
			return err
		}
	}
	return nil
}

func (w *Writer) run(tx *sql.Tx) {
	indicators, err := prepare(tx, "indicators", 9)
	var exposures table
	if err == nil {
		exposures, err = prepare(tx, "exposures", 8)
	}
	// What is handed over after a failure is taken and left, so no Add waits.
	for h := range w.in {
		if err != nil {
			continue
		}
		err = indicators.write(len(h.Indicators), func(i int, to []any) []any {
			m := h.Indicators[i]
			flags := 0
			if m.Dollar {
				flags |= flagDollar
			}
			if m.InPath {
				flags |= flagInPath
			}
			return append(to, h.File, i, m.Type, m.Value, m.Start, m.Line, flags, stamp(m.First), stamp(m.Last))
		})
		if err == nil {
			err = exposures.write(len(h.Exposures), func(i int, to []any) []any {
				e := h.Exposures[i]
				return append(to, h.File, i, e.Kind, e.Value, e.Account, e.Form, e.Service, e.Line)
			})
		}
	}
	if err != nil {
		w.done <- errors.Join(fmt.Errorf("store: %w", err), tx.Rollback())
		return
	}
	if err = tx.Commit(); err != nil {
		err = fmt.Errorf("store: %w", err)
	}
	w.done <- err
}

// SetFiles records the files as the timeline places them.
func (d *DB) SetFiles(files []File) error {
	return d.fill("files", 11, len(files), func(i int, to []any) []any {
		f := files[i]
		var intent any
		if f.Intent != "" {
			intent = f.Intent
		}
		return append(to, f.ID, f.Path, f.Role, f.Size, f.Lines, f.SHA256, f.Note, f.Step, stamp(f.Time), f.Log, intent)
	})
}

// SetIntents records the intents. The number of an intent is that of its
// identifier, where it has one a row can hold.
func (d *DB) SetIntents(intents []Intent) error {
	return d.fill("intents", 8, len(intents), func(i int, to []any) []any {
		in := intents[i]
		var number any
		if n, err := strconv.ParseInt(strings.TrimLeft(in.ID, "i"), 10, 64); err == nil {
			number = n
		}
		return append(to, in.ID, number, in.Task, strings.Join(in.Forms, ", "), stamp(in.First), stamp(in.Last), in.Files, in.Requests)
	})
}

// fill writes the rows of a table in one transaction.
func (d *DB) fill(name string, columns, n int, row func(i int, to []any) []any) error {
	tx, err := d.db.Begin()
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	t, err := prepare(tx, name, columns)
	if err == nil {
		err = t.write(n, row)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("store: %s: %w", name, err), tx.Rollback())
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("store: %s: %w", name, err)
	}
	return nil
}

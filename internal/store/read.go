package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Indicators calls visit with each indicator of a file, in the order they
// were found.
func (d *DB) Indicators(file int64, visit func(Indicator)) error {
	rows, err := d.indicators.Query(file)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	for rows.Next() {
		var m Indicator
		var flags int
		var first, last sql.NullString
		if err = rows.Scan(&m.Type, &m.Value, &m.Start, &m.Line, &flags, &first, &last); err != nil {
			break
		}
		m.Dollar, m.InPath = flags&flagDollar != 0, flags&flagInPath != 0
		if m.First, err = instant(first); err != nil {
			break
		}
		if m.Last, err = instant(last); err != nil {
			break
		}
		visit(m)
	}
	return ended(rows, err)
}

// Exposures returns the exposed values of a file, in the order they were found.
func (d *DB) Exposures(file int64) ([]Exposure, error) {
	rows, err := d.exposures.Query(file)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return exposed(rows)
}

// ExposuresOn returns the exposed values of a file on the lines from one
// line to another, both counted in.
func (d *DB) ExposuresOn(file int64, from, to int) ([]Exposure, error) {
	rows, err := d.between.Query(file, from, to)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return exposed(rows)
}

func exposed(rows *sql.Rows) ([]Exposure, error) {
	var out []Exposure
	var err error
	for rows.Next() {
		var e Exposure
		if err = rows.Scan(&e.Kind, &e.Value, &e.Account, &e.Form, &e.Service, &e.Line); err != nil {
			break
		}
		out = append(out, e)
	}
	return out, ended(rows, err)
}

// Values returns the indicators of one type that a file holds, in the order
// they were found.
func (d *DB) Values(file int64, typ string) ([]string, error) {
	rows, err := d.values.Query(file, typ)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	var out []string
	for rows.Next() {
		var value string
		if err = rows.Scan(&value); err != nil {
			break
		}
		out = append(out, value)
	}
	return out, ended(rows, err)
}

// Count is how many different values the files hold of one type of indicator.
type Count struct {
	Type   string
	Values int
}

// Counts counts the different values of each type of indicator, by type.
func (d *DB) Counts() ([]Count, error) {
	rows, err := d.db.Query(`SELECT type, COUNT(DISTINCT value) FROM indicators GROUP BY type ORDER BY type`)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	var out []Count
	for rows.Next() {
		var c Count
		if err = rows.Scan(&c.Type, &c.Values); err != nil {
			break
		}
		out = append(out, c)
	}
	return out, ended(rows, err)
}

// Holding is one place a value stands: the file, and when the requests of a
// log hold it there.
type Holding struct {
	File        int64
	First, Last time.Time
}

// EachValue calls visit with each different indicator and every place it
// stands, by type and then by value, as bytes order them. The places are
// those of one call only. A visit that fails ends the reading.
func (d *DB) EachValue(visit func(typ, value string, held []Holding) error) error {
	rows, err := d.db.Query(`SELECT type, value, file, first, last FROM indicators ORDER BY type, value, file, seq`)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	var typ, value string
	var held []Holding
	for rows.Next() {
		var t, v string
		var h Holding
		var first, last sql.NullString
		if err = rows.Scan(&t, &v, &h.File, &first, &last); err != nil {
			break
		}
		if h.First, err = instant(first); err != nil {
			break
		}
		if h.Last, err = instant(last); err != nil {
			break
		}
		if len(held) > 0 && (t != typ || v != value) {
			if err = visit(typ, value, held); err != nil {
				break
			}
			held = held[:0]
		}
		typ, value, held = t, v, append(held, h)
	}
	if err = ended(rows, err); err == nil && len(held) > 0 {
		err = visit(typ, value, held)
	}
	return err
}

// ended closes the rows of a query and gives the first failure of the
// reading, of the rows or of the close.
func ended(rows *sql.Rows, err error) error {
	if err == nil {
		err = rows.Err()
	}
	if err = errors.Join(err, rows.Close()); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

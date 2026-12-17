// Package evidence holds the record of one file of evidence.
package evidence

import (
	"time"

	"github.com/get-sybers/slopmop/internal/nametime"
)

type Role string

const (
	Script Role = "script"
	Output Role = "output"
	Other  Role = "other"
)

type Note string

const (
	Binary     Note = "binary"
	Oversize   Note = "oversize"
	Unreadable Note = "unreadable"
)

type File struct {
	// Path is below the folder, slash separated and unique.
	Path string
	Name string
	Role Role
	Size int64
	// Lines is meaningful only when Note is empty.
	Lines    int
	Modified time.Time
	// Created is when the file was made, where its file system records it.
	Created time.Time
	// Changed and Accessed are when the record of the file was last changed
	// and when the file was last read, where an image keeps them.
	Changed, Accessed time.Time
	// Origin is where a file read from an image lies in it.
	Origin  Origin
	Stamp   nametime.Stamp
	Stamped bool
	SHA256  string
	Note    Note
	// Addresses are those the read looked for that the bytes of a file whose
	// text is not read hold: a binary, or a file over the limit of a text.
	Addresses []string
	// Strings are the UTF-16 strings of a binary that hold a mark the read
	// looked for: a compiled page keeps the path it was compiled for.
	Strings []string
}

// Origin is where a file lies in an image: the image, the place of its
// volume in the stack of the image, its path in the volume and its record
// there, the inode or the record of the master file table.
type Origin struct {
	Image, Volume, Path, Record string
}

// Time is when a file is placed in the timeline: the time in its name, or
// else when it was last modified. The zero time means it has neither.
func (f File) Time() time.Time {
	switch {
	case f.Stamped:
		return f.Stamp.Time
	case f.dropped():
		return f.Created
	}
	return f.Modified
}

// dropped reports a file that came to its volume after it was last changed:
// one brought from elsewhere, which landed when its volume says it was made.
func (f File) dropped() bool {
	return f.Origin.Volume != "" && f.Created.After(f.Modified)
}

// Made is when a file was made, and whether its file system says so. In a
// volume of an image that is when it landed there. In a folder a creation
// time after the last change is that of a copy, and the timeline's is taken.
func (f File) Made() (at time.Time, recorded bool) {
	if !f.Created.IsZero() && (f.Origin.Volume != "" || !f.Created.After(f.Modified)) {
		return f.Created, true
	}
	return f.Time(), false
}

// Within reports whether the time of a file is from one instant until
// another, both counted in; a zero instant leaves that side open. A name
// that gives a day and no time stands for the whole day.
func (f File) Within(from, until time.Time) bool {
	if from.IsZero() && until.IsZero() {
		return true
	}
	first := f.Time()
	if first.IsZero() {
		return false
	}
	last := first
	if f.Stamped && f.Stamp.Precision == nametime.Day {
		last = first.Add(24*time.Hour - time.Nanosecond)
	}
	return (until.IsZero() || !first.After(until)) && (from.IsZero() || !last.Before(from))
}

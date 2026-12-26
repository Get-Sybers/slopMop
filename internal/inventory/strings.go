package inventory

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
)

// The bounds on the strings read from a binary: evidence is hostile.
const (
	// maxMarked is the largest binary that is searched for a mark.
	maxMarked = 4 << 20
	// maxWide is the most bytes of one string, and maxStrings the most strings of one file.
	maxWide    = 64 << 10
	maxStrings = 16
)

// wideMarks writes each mark as UTF-16 little-endian.
func wideMarks(marks []string) [][]byte {
	wide := make([][]byte, 0, len(marks))
	for _, mark := range marks {
		var b []byte
		for _, unit := range utf16.Encode([]rune(mark)) {
			b = binary.LittleEndian.AppendUint16(b, unit)
		}
		if len(b) > 0 {
			wide = append(wide, b)
		}
	}
	return wide
}

// wideStrings returns the UTF-16 strings of a binary that hold a mark, in
// the order they stand, each once. A string of the user strings of a .NET
// assembly is read by its length; any other ends where its text does.
func wideStrings(data []byte, marks [][]byte) []string {
	if len(marks) == 0 || len(data) > maxMarked {
		return nil
	}
	var found []string
	// ahead is where each mark next stands, so a mark the file lacks is looked for once.
	ahead := make([]int, len(marks))
	for m := range ahead {
		ahead[m] = -1
	}
	for at := 0; at < len(data) && len(found) < maxStrings; {
		next, size := len(data), 0
		for m, mark := range marks {
			if ahead[m] < at {
				ahead[m] = len(data)
				if i := bytes.Index(data[at:], mark); i >= 0 {
					ahead[m] = at + i
				}
			}
			if ahead[m] < next {
				next, size = ahead[m], len(mark)
			}
		}
		if next == len(data) {
			break
		}
		start, end := wideBounds(data, next, next+size)
		// The marks a string holds past its first are of that string.
		at = max(end, next+size)
		units := make([]uint16, 0, (end-start)/2)
		for i := start; i+1 < end; i += 2 {
			units = append(units, binary.LittleEndian.Uint16(data[i:]))
		}
		found = append(found, string(utf16.Decode(units)))
	}
	return found
}

// wideBounds returns where the string that holds a mark begins and ends.
func wideBounds(data []byte, mark, after int) (start, end int) {
	start = mark
	for start-2 >= 0 && mark-start < maxWide && plain(data[start-2], data[start-1]) {
		start -= 2
	}
	// The walk back may take what stands before the string for characters of it,
	// so the string begins where a length says that it holds the mark. Of two
	// such places the one that gives more is taken, so that nothing is cut off.
	begins := -1
	for from := start; from <= mark; from += 2 {
		if length, ok := blobLength(data, from); ok && from+length-1 >= max(after, end+1) {
			begins, end = from, from+length-1
		}
	}
	if begins >= 0 {
		return begins, end
	}
	end = after
	for end+1 < len(data) && end-start < maxWide && plain(data[end], data[end+1]) {
		end += 2
	}
	return start, end
}

// plain reports a UTF-16 unit of the text a path and its code are written
// in: Latin, Greek and Cyrillic letters, general punctuation, among it the
// curly quotation marks and the line separators, and the full-width forms.
func plain(low, high byte) bool {
	unit := uint16(low) | uint16(high)<<8
	return unit >= 0x20 && unit < 0x0800 && unit != 0x7f || unit >= 0x2000 && unit <= 0x206f || unit >= 0xff00 && unit <= 0xffef
}

// blobLength reads the length that stands before a string of the user
// strings of a .NET assembly (ECMA-335, II.24.2.4): one, two or four bytes,
// then the string and one more byte, which is 0 or 1. It is false where none fits.
func blobLength(data []byte, start int) (int, bool) {
	fits := func(length int) bool {
		return length >= 3 && length%2 == 1 && length-1 <= maxWide && start+length <= len(data) && data[start+length-1] <= 1
	}
	if start >= 2 && data[start-2]&0xc0 == 0x80 {
		if length := int(data[start-2]&0x3f)<<8 | int(data[start-1]); fits(length) {
			return length, true
		}
	}
	if start >= 4 && data[start-4]&0xe0 == 0xc0 {
		length := int(data[start-4]&0x1f)<<24 | int(data[start-3])<<16 | int(data[start-2])<<8 | int(data[start-1])
		if fits(length) {
			return length, true
		}
	}
	if start >= 1 && data[start-1] < 0x80 && fits(int(data[start-1])) {
		return int(data[start-1]), true
	}
	return 0, false
}

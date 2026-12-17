package inventory

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// wide16 writes a text of any letters as UTF-16 little-endian.
func wide16(text string) []byte {
	var b []byte
	for _, unit := range utf16.Encode([]rune(text)) {
		b = binary.LittleEndian.AppendUint16(b, unit)
	}
	return b
}

// blob writes a text as a user string of a .NET assembly: its length, the
// text as UTF-16 and one more byte.
func blob(text string) []byte {
	body := append(wide16(text), 1)
	size := uint32(len(body)) //nolint:gosec // a test string is far below 4 GiB
	switch {
	case size < 0x80:
		return append([]byte{byte(size)}, body...)
	case size < 0x4000:
		return append(binary.BigEndian.AppendUint16(nil, 0x8000|uint16(size)), body...)
	default:
		return append(binary.BigEndian.AppendUint32(nil, 0xc0000000|size), body...)
	}
}

// A binary gives the UTF-16 strings that hold a mark: one of the user
// strings of an assembly whole, by its length, and any other as far as its
// text runs. What holds no mark, and a file over the limit, gives none.
func TestWideStrings(t *testing.T) {
	const mark = ")\u2028"
	marks := wideMarks([]string{mark, ")\u2029", ""})
	if len(marks) != 2 {
		t.Fatalf("wideMarks keeps %d marks, want 2", len(marks))
	}
	path := "~/:\u201d,1)\u2028Shared Sub New()\u2028Shell(\u201cver\u201d)\u2028End Sub/.../default.aspx"
	foreign := "~/:\u201d,1)\u2028Shell(\u201cecho \u4f60\u597d\u201d)\u2028End Sub"
	long := "/:\u201d,1)\u2028" + strings.Repeat("a", 9000)
	huge := "/:\u201d,1)\u2028" + strings.Repeat("a", maxWide)
	for _, tt := range []struct {
		name string
		data []byte
		want []string
	}{
		{"no mark", slices.Concat([]byte("MZ\x00\x00"), blob("~/default.aspx"), wide16("a (b")), nil},
		{"a user string, between others", slices.Concat([]byte("MZ\x00#US\x00\x00"), blob("first"), blob(path), blob("second"), make([]byte, 8)), []string{path}},
		{"a user string that holds other letters", slices.Concat([]byte{0}, blob("x"), blob(foreign), blob("y")), []string{foreign}},
		{"a user string of two length bytes", slices.Concat(blob("x"), blob(long), blob("y")), []string{long}},
		{"a string with no length", slices.Concat([]byte{0, 0, 0xff, 0xfe, 0, 0}, wide16(path), []byte{0, 0, 1, 2}), []string{path}},
		{"two strings, each once", slices.Concat(blob(path), []byte{0, 0}, blob(path+"?a")), []string{path, path + "?a"}},
		{"a string longer than is read", slices.Concat([]byte{0, 0}, wide16(huge), []byte{0, 0}), []string{huge[:len("/:\u201d,1)\u2028")+maxWide/2-8]}},
	} {
		got := wideStrings(tt.data, marks)
		if tt.name == "a string longer than is read" {
			if len(got) == 0 || len(got[0]) > maxWide || !strings.HasPrefix(got[0], "/:\u201d,1)\u2028aaa") {
				t.Errorf("%s: %d strings, the first of %d bytes", tt.name, len(got), len(strings.Join(got, "")))
			}
			continue
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: wideStrings = %q, want %q", tt.name, got, tt.want)
		}
	}
	many := bytes.Repeat(slices.Concat(blob(path), []byte{0, 0}), maxStrings+4)
	if got := wideStrings(many, marks); len(got) != maxStrings {
		t.Errorf("a file of %d strings gives %d, want %d", maxStrings+4, len(got), maxStrings)
	}
	if got := wideStrings(slices.Concat(blob(path), make([]byte, maxMarked)), marks); got != nil {
		t.Errorf("a file over the limit gives %q", got)
	}
	if got := wideStrings(blob(path), nil); got != nil {
		t.Errorf("a read with no mark gives %q", got)
	}
}

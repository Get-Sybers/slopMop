package vars

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

// FuzzRead: the variables of a text are those its lines set, one line at a
// time, and a text they are written into grows by a bounded amount.
func FuzzRead(f *testing.F) {
	fields, err := LoadFields()
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{
		"A=1\nexport B=\"two\"\r\nset C=%A%\n$d = 'x'\nA=3\n", "KEY=${KEY:-abc}\nURL=http://a/?b=c\n", "A=b\necho $A${A}$a$B\n", "a=\"it's\"\n", "=\n==\n $ = 1", "\u017f=1\nK=2",
		"A=" + strings.Repeat("x", 3000) + "\n" + strings.Repeat("$A", 500), "<?php $c = $_GET['c']; $_REQUEST[d]; ${_GET['e']}",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		set := Read(text)
		if want := onePass(text); !maps.Equal(set, want) {
			t.Errorf("Read(%q) = %q, and one pass gives %q", text, set, want)
		}
		grown := set.Expand(text)
		if len(grown) > len(text)+maxGrown {
			t.Errorf("%d bytes grew to %d", len(text), len(grown))
		}
		if !strings.Contains(text, "$") && grown != text {
			t.Errorf("Expand(%q) = %q, and the text names no variable", text, grown)
		}
		names := fields.Read(text)
		if len(names) > maxFields {
			t.Errorf("%d fields", len(names))
		}
		for i, name := range names {
			if !strings.Contains(text, name) || slices.Contains(names[:i], name) {
				t.Errorf("the field %q of %q is not in the text, or stands twice", name, text)
			}
		}
	})
}

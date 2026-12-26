package evidencetest

import (
	"strings"
	"testing"
)

// failing records what a helper says of a test and lets the test go on.
type failing struct {
	testing.TB
	said []string
}

func (f *failing) Helper() {}

func (f *failing) Errorf(format string, _ ...any) { f.said = append(f.said, format) }

func TestPaced(t *testing.T) {
	const size = 8 << 10
	for _, tt := range []struct {
		name  string
		work  func(text string) int
		fails bool
	}{
		{"one pass", func(text string) int { return strings.Count(text, "a") }, false},
		{"a pass from every byte", func(text string) int {
			n := 0
			for i := range len(text) {
				for j := i; j < len(text); j++ {
					if text[j] == 'b' {
						n++
					}
				}
			}
			return n
		}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, total := &failing{TB: t}, 0
			Paced(f, size, Repeated("", "a", ""), func(text string) { total += tt.work(text) })
			if fails := len(f.said) > 0; fails != tt.fails {
				t.Errorf("fails = %v, want %v: %q (%d)", fails, tt.fails, f.said, total)
			}
		})
	}
}

func TestRepeated(t *testing.T) {
	for _, tt := range []struct {
		start, unit, end string
		size             int
		want             string
	}{
		{"<", "ab", ">", 6, "<ababab>"},
		{"", "u\x00 ", "", 9, "u0 u1 u2 "},
		{"a", "", "b", 9, "ab"},
	} {
		if got := Repeated(tt.start, tt.unit, tt.end)(tt.size); got != tt.want {
			t.Errorf("Repeated(%q, %q, %q)(%d) = %q, want %q", tt.start, tt.unit, tt.end, tt.size, got, tt.want)
		}
	}
}

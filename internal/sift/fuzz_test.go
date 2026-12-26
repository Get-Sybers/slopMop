package sift_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/get-sybers/slopmop/internal/sift"
)

// FuzzRead: what a plan promises holds of every match of any expression in
// any text, and an expression turned round finds the same. A promise that is
// broken hides evidence: the expression is then not run where it matches.
func FuzzRead(f *testing.F) {
	for _, expr := range []string{
		`(?i)https?://[^\s'"]+`, `\b(?:\d{1,3}\.){3}\d{1,3}\b`, `(?m)^key=\w+$`, `(?:ab){2,3}c|d*e+`, `(?i)\bkubectl\b.*\|\s*sh\b`, `x(?i)yz\d`, `caf\x{e9}|\x{212a}`, `(?s)a.b`, `a|`, `[^a]`, `(?i:s)k`,
	} {
		for _, text := range []string{
			"see HTTPS://a.example/b and 10.20.30.40\nkey=1\nabababc de", "\u212aubectl get | \u017fh\r\ncaf\u00e9 xyz7", "a\nb a\xffb", "",
		} {
			f.Add(expr, text)
		}
	}
	f.Fuzz(func(t *testing.T, expr, text string) {
		// A \Q that is not ended takes in the bracket that is put behind the expression.
		if len(expr) > 100 || len(text) > 1<<10 || strings.Contains(expr, `\Q`) {
			t.Skip()
		}
		rx, err := regexp.Compile(expr)
		plan, bad := sift.Read(expr)
		turned, worse := sift.Backwards(expr)
		if err != nil || bad != nil || worse != nil {
			return
		}
		folds := sift.Folds(text)
		found := rx.FindAllString(text, -1)
		for _, match := range found {
			if !folds && !sift.Holds(sift.Lower(match), plan.Needs) {
				t.Errorf("%s: the match %q holds no text of one of %q", expr, match, plan.Needs)
			}
			if len(match) < plan.Least {
				t.Errorf("%s: the match %q is shorter than %d bytes", expr, match, plan.Least)
			}
			if plan.InLine && (match == "" || strings.Contains(match, "\n")) {
				t.Errorf("%s: the match %q is not in a line", expr, match)
			}
			for i := 0; plan.Shaped && i < len(match); i++ {
				if !plan.Made[match[i]] {
					t.Errorf("%s: the match %q holds %q, which no match is made of", expr, match, match[i])
				}
			}
		}
		if plan.InLine {
			var apart []string
			for line := range strings.Lines(text) {
				apart = append(apart, rx.FindAllString(line, -1)...)
			}
			if !slices.Equal(apart, found) {
				t.Errorf("%s: a search of each line of %q finds %q, and one of the whole %q", expr, text, apart, found)
			}
		}
		forwards, backwards := regexp.MustCompile(`(?:`+expr+`)\z`), regexp.MustCompile(`\A(?:`+turned+`)`)
		if want, got := forwards.MatchString(text), backwards.Match(sift.Turned(nil, text)); got != want {
			t.Errorf("%q turned is %q: on %q it finds %v, and the expression finds %v at the end", expr, turned, text, got, want)
		}
	})
}

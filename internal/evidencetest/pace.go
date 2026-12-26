package evidencetest

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	// quick is how long work may take without a closer look, and far how many
	// times as long a text four times the size may take: 4 is in step, 16 is the square.
	quick = 60 * time.Millisecond
	far   = 9
	// patience is how long one run may last. Go's fuzzer ends an input that
	// runs on when its own time is up, and says nothing of it.
	patience = 30 * time.Second
)

// Paced times work on a text of a size and on one four times as long, and
// fails the test when the longer takes far more than four times the time: a
// file holds up to 64 MiB, and work that grows with the square never ends.
func Paced(tb testing.TB, size int, text func(size int) string, work func(text string)) {
	tb.Helper()
	long := text(4 * size)
	if timed(tb, long, work) < quick {
		return
	}
	// A busy machine slows one run and seldom each of three, so the quickest counts.
	least := func(text string) time.Duration {
		best := timed(tb, text, work)
		for range 2 {
			best = min(best, timed(tb, text, work))
		}
		return best
	}
	short := text(size)
	before, after := least(short), least(long)
	if after > quick && after > far*before {
		tb.Errorf("%d bytes took %v and %d bytes %v: the work grows with the square of the text", len(short), before, len(long), after)
	}
}

// timed says how long work takes, and ends the test when it takes too long.
func timed(tb testing.TB, text string, work func(text string)) time.Duration {
	tb.Helper()
	begun, done := time.Now(), make(chan time.Duration, 1)
	go func() {
		work(text)
		done <- time.Since(begun)
	}()
	select {
	case took := <-done:
		return took
	case <-time.After(patience):
		tb.Fatalf("%d bytes were not read in %v", len(text), patience)
		return 0
	}
}

// Repeated gives a text of about a size: a start, a unit over and over, and
// an end. A NUL in the unit is written as the number of the repetition, so
// that a text can hold many different values.
func Repeated(start, unit, end string) func(size int) string {
	return func(size int) string {
		var b strings.Builder
		b.WriteString(start)
		for n := 0; b.Len() < size && unit != ""; n++ {
			b.WriteString(strings.ReplaceAll(unit, "\x00", strconv.Itoa(n)))
		}
		b.WriteString(end)
		return b.String()
	}
}

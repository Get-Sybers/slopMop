package intel

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/get-sybers/slopmop/internal/evidencetest"
	"github.com/get-sybers/slopmop/internal/indicator"
)

// oneByOne is Match as a look at every entry for each indicator: what the
// search by value and by range must equal.
func (w Watchlist) oneByOne(indicators []indicator.Match) []Hit {
	var hits []Hit
	seen := map[string]bool{}
	for _, ind := range indicators {
		low := strings.ToLower(ind.Value)
		addr, err := netip.ParseAddr(low)
		for _, e := range w.entries {
			inRange := err == nil && e.prefix.IsValid() && e.prefix.Contains(addr)
			if e.Value != low && !inRange || e.Type != "" && !strings.EqualFold(e.Type, ind.Type) || seen[low+"\x00"+e.Attribution] {
				continue
			}
			seen[low+"\x00"+e.Attribution] = true
			hits = append(hits, Hit{Value: ind.Value, Type: ind.Type, Attribution: e.Attribution})
		}
	}
	return hits
}

// FuzzMatch: the matches found by value and by range are those a look at
// every entry finds, whatever the watchlist and the evidence hold.
func FuzzMatch(f *testing.F) {
	f.Add("10.0.0.0/8 10.1.0.0/16 10.1.2.3 evil.example ::/0 fe80::/10", "10.1.2.3 EVIL.example 11.0.0.1 fe80::1%eth0 10.0.0.0/8 ::ffff:10.1.2.3", uint8(3))
	f.Add("0.0.0.0/0 1.2.3.4/32 1.2.3.4/33 ::ffff:1.2.3.0/120 \u212a", "1.2.3.4 k \u212a ::ffff:1.2.3.4 1.2.3.4/32", uint8(0))
	f.Fuzz(func(t *testing.T, listing, evidence string, types uint8) {
		names := []string{"", "IPv4", "domain"}
		var entries []map[string]string
		for i, value := range strings.Fields(listing) {
			entries = append(entries, map[string]string{"value": value, "type": names[(int(types)+i)%3], "attribution": fmt.Sprintf("actor %d", i%4)})
		}
		data, err := json.Marshal(entries)
		if err != nil || len(entries) == 0 {
			t.Skip()
		}
		w, err := LoadWatchlist(data)
		if err != nil {
			t.Fatalf("LoadWatchlist(%s): %v", data, err)
		}
		var found []indicator.Match
		for i, value := range strings.Fields(evidence) {
			found = append(found, indicator.Match{Type: []string{"IPv4", "Domain"}[i%2], Value: value})
		}
		if got, want := w.Match(found), w.oneByOne(found); !slices.Equal(got, want) {
			t.Errorf("Match of %q against %s = %+v, and one by one %+v", evidence, data, got, want)
		}
	})
}

// FuzzLoadWatchlist: a watchlist is read or refused, and what is read of it
// matches its own values.
func FuzzLoadWatchlist(f *testing.F) {
	f.Add([]byte(`[{"value":"198.51.100.0/24","type":"IPv4","attribution":"actor"}]`))
	f.Add([]byte(`{"type":"bundle","objects":[{"type":"indicator","id":"indicator--1","pattern":"[domain-name:value = 'it\\'s.example' OR ipv4-addr:value='198.51.100.7']"}]}`))
	f.Add([]byte(`[null]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		w, err := LoadWatchlist(data)
		if err != nil {
			return
		}
		entries := 0
		for _, c := range w.Campaigns() {
			entries += c.Entries
		}
		if entries != w.Len() {
			t.Errorf("the campaigns name %d entries of %d", entries, w.Len())
		}
		for _, e := range w.entries {
			if hits := w.Match([]indicator.Match{{Type: e.Type, Value: e.Value}}); len(hits) == 0 {
				t.Errorf("%+v does not match itself", e)
			}
		}
	})
}

// A watchlist of thousands meets a file of as many addresses in a time that
// grows with their number and no faster.
func TestMatchPace(t *testing.T) {
	evidencetest.Paced(t, 32<<10, evidencetest.Repeated("", "10.0.\x00.example 192.0.2.\x00/32 ", ""), func(text string) {
		var entries []entry
		var found []indicator.Match
		for i, value := range strings.Fields(text) {
			entries = append(entries, entry{Value: value, Attribution: "actor"})
			found = append(found, indicator.Match{Type: "IPv4", Value: fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)}, indicator.Match{Value: value})
		}
		listed(entries).Match(found)
	})
}

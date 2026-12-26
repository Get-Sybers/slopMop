package command

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/get-sybers/slopmop/internal/evidencetest"
	"github.com/get-sybers/slopmop/internal/exposure"
)

// sameAccount reports whether two names are one account: the same name, or
// a bare name and the same name with its domain after it.
func sameAccount(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	if a == "" || b == "" {
		return false
	}
	bare := func(name, full string) bool {
		local, _, qualified := strings.Cut(full, "@")
		return qualified && !strings.Contains(name, "@") && strings.EqualFold(name, local)
	}
	return bare(a, b) || bare(b, a)
}

// standsFor finds the first place that stands for another by a look at every
// one, -1 where none does: what the search by keys must find.
func standsFor(all []exposed, i int) int {
	covers := func(a, b exposed) bool {
		return (a.account == "" || a.account == b.account) && !slices.ContainsFunc(a.services, func(of string) bool { return !slices.Contains(b.services, of) })
	}
	for j := range all {
		a, b := all[i], all[j]
		if i == j || a.kind.Name != b.kind.Name || a.value != b.value {
			continue
		}
		if a.kind.Secret {
			if (sameAccount(a.account, b.account) && j < i) || (a.account == "" && b.account != "") {
				return j
			}
			continue
		}
		if a.form == b.form && covers(a, b) && (!covers(b, a) || j < i) {
			return j
		}
	}
	return -1
}

// FuzzMergeOwned: the place that stands for another is the one a look at
// every place finds, and no line and no thing a value is for is lost.
func FuzzMergeOwned(f *testing.F) {
	f.Add("alice", "alice@corp.example", []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	f.Add("\u017fvc", "SVC@", []byte{16, 0, 17, 33, 1, 48, 5, 200, 201, 202, 16, 80, 81})
	f.Add("@corp.example", "a@b@c", []byte{255, 254, 253, 12, 13, 14, 60, 61, 62})
	f.Fuzz(func(t *testing.T, one, other string, picks []byte) {
		if len(picks) > 64 {
			t.Skip()
		}
		accounts := []string{"", one, other, strings.ToUpper(one)}
		kinds := []exposure.Kind{{Name: "password", Secret: true}, {Name: "username", Account: true}}
		var all []exposed
		seen := map[string]bool{}
		for i, pick := range picks {
			e := exposed{
				kind: kinds[pick&1], value: strconv.Itoa(int(pick>>1) & 1), account: accounts[int(pick>>2)&3], count: 1 << (i % 30),
				cites: []cite{{"f", i + 1}}, within: []string{strconv.Itoa(i % 3)},
			}
			if host := int(pick>>4) & 3; host > 0 {
				e.services = []string{"host" + strconv.Itoa(host)}
			}
			// A value is read once with each thing that is said of it.
			key := strings.Join(append([]string{e.kind.Name, e.value, e.account}, e.services...), "\x00")
			if !seen[key] {
				seen[key] = true
				all = append(all, e)
			}
		}
		at := places{}
		for i, e := range all {
			if e.kind.Secret {
				at.fileSecret(e.value, e.account, i)
			} else {
				at.fileOther(e.kind.Name+e.value, e, i)
			}
		}
		for i, e := range all {
			got := at.ofOther(e.kind.Name+e.value, e, i)
			if e.kind.Secret {
				got = at.ofSecret(e.value, e.account, i)
			}
			if want := standsFor(all, i); got != want {
				t.Errorf("place %d of %+v is one with %d, want %d", i, all, got, want)
			}
		}
		lines, services := 0, map[string]bool{}
		note := func(of []exposed, sign int) {
			for _, e := range of {
				lines += sign * e.count
				for _, host := range e.services {
					services[e.kind.Name+e.value+host] = sign > 0
				}
			}
		}
		note(all, 1)
		merged := mergeOwned(slices.Clone(all))
		note(merged, -1)
		for host, missing := range services {
			if missing {
				t.Errorf("%+v is for %s no longer", all, host)
			}
		}
		if again := mergeOwned(slices.Clone(all)); lines != 0 || !reflect.DeepEqual(merged, again) {
			t.Errorf("%d lines of %+v are lost, or it is merged two ways", lines, all)
		}
	})
}

// One password tried for thousands of accounts on thousands of hosts is
// merged in a time that grows with their number and no faster.
func TestMergeOwnedPace(t *testing.T) {
	for name, account := range map[string]string{"one account": "svc", "many accounts": "svc\x00@corp.example", "no account": ""} {
		for _, kind := range []exposure.Kind{{Name: "password", Secret: true}, {Name: "username", Account: true}} {
			t.Run(name+" of a "+kind.Name, func(t *testing.T) {
				evidencetest.Paced(t, 4000, func(size int) string { return strings.Repeat("x", size) }, func(text string) {
					all := make([]exposed, len(text))
					for i := range all {
						number := strconv.Itoa(i)
						all[i] = exposed{kind: kind, value: "same", account: strings.ReplaceAll(account, "\x00", number), services: []string{"10.0.0." + number}, count: 1, within: []string{number}}
					}
					mergeOwned(all)
				})
			})
		}
	}
}

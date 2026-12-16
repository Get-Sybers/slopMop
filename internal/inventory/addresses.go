package inventory

import (
	"bytes"
	"slices"
	"strings"
)

// addresses holds the addresses a read looks for in the bytes of a file, by
// the first four bytes of their domain, in lower case. A binary keeps a
// string as ASCII or as UTF-16 little-endian, so both are looked for.
type addresses struct {
	byDomain map[[4]byte][]string
	// keep is how many bytes of one piece the next is read with: the most an
	// address takes as UTF-16.
	keep int
}

func indexAddresses(list []string) addresses {
	x := addresses{byDomain: map[[4]byte][]string{}}
	for _, a := range list {
		a = strings.ToLower(a)
		_, domain, ok := strings.Cut(a, "@")
		if !ok || len(domain) < 4 {
			continue
		}
		key := [4]byte{domain[0], domain[1], domain[2], domain[3]}
		x.byDomain[key] = append(x.byDomain[key], a)
		x.keep = max(x.keep, 2*len(a))
	}
	return x
}

// scan is the search of one file, a writer in the one pass over its bytes.
// The end of each piece is read again with the start of the next, so an
// address that runs from one piece into the next is found.
type scan struct {
	index      addresses
	tail, edge []byte
	found      map[string]bool
}

func (x addresses) scan() *scan {
	return &scan{index: x, found: map[string]bool{}}
}

func (s *scan) Write(p []byte) (int, error) {
	if len(s.index.byDomain) == 0 {
		return len(p), nil
	}
	keep := s.index.keep
	s.edge = append(append(s.edge[:0], s.tail...), p[:min(len(p), keep)]...)
	s.index.find(s.edge, s.found)
	s.index.find(p, s.found)
	s.edge = append(append(s.edge[:0], s.tail...), p[max(0, len(p)-keep):]...)
	s.tail = append(s.tail[:0], s.edge[max(0, len(s.edge)-keep):]...)
	return len(p), nil
}

// held returns the addresses found, sorted.
func (s *scan) held() []string {
	if len(s.found) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.found))
	for a := range s.found {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

// find adds to found each address that b holds, at each @ in it.
func (x addresses) find(b []byte, found map[string]bool) {
	for i := 0; i < len(b); {
		j := bytes.IndexByte(b[i:], '@')
		if j < 0 {
			return
		}
		at := i + j
		x.ascii(b, at, found)
		x.wide(b, at, found)
		i = at + 1
	}
}

func (x addresses) ascii(b []byte, at int, found map[string]bool) {
	if at+5 > len(b) {
		return
	}
	key := [4]byte{lower(b[at+1]), lower(b[at+2]), lower(b[at+3]), lower(b[at+4])}
	for _, a := range x.byDomain[key] {
		local, domain, _ := strings.Cut(a, "@")
		if at >= len(local) && at+1+len(domain) <= len(b) &&
			foldEqual(b[at-len(local):at], local) && foldEqual(b[at+1:at+1+len(domain)], domain) {
			found[a] = true
		}
	}
}

func (x addresses) wide(b []byte, at int, found map[string]bool) {
	if at+10 > len(b) || b[at+1] != 0 {
		return
	}
	var key [4]byte
	for k := range key {
		if b[at+3+2*k] != 0 {
			return
		}
		key[k] = lower(b[at+2+2*k])
	}
	for _, a := range x.byDomain[key] {
		local, domain, _ := strings.Cut(a, "@")
		if at >= 2*len(local) && at+2+2*len(domain) <= len(b) &&
			wideEqual(b[at-2*len(local):at], local) && wideEqual(b[at+2:at+2+2*len(domain)], domain) {
			found[a] = true
		}
	}
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// foldEqual reports whether b is s, which is in lower case, whatever the case of b.
func foldEqual(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := range b {
		if lower(b[i]) != s[i] {
			return false
		}
	}
	return true
}

// wideEqual is foldEqual for b written as UTF-16 little-endian.
func wideEqual(b []byte, s string) bool {
	if len(b) != 2*len(s) {
		return false
	}
	for i := range len(s) {
		if lower(b[2*i]) != s[i] || b[2*i+1] != 0 {
			return false
		}
	}
	return true
}

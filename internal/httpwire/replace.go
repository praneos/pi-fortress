package httpwire

import "bytes"

// Index is bytes.Index tuned for needles whose first byte is a common
// letter. bytes.Index scans with memchr on byte 0 and verifies each hit.
// With an 's' or 'g', every twentieth byte is a hit, and the scan runs at
// memory-compare speed. A scan for the rarest byte of the needle keeps it
// in memchr. Same result as bytes.Index.
func Index(src, needle []byte) int {
	n := len(needle)
	if n < 2 || len(src) < n {
		if n == 0 {
			return 0
		}
		return bytes.Index(src, needle)
	}
	k := rareOffset(needle)
	c := needle[k]
	// Search only where a full needle fits: byte k must sit at
	// [k, len(src)-n+k].
	for i := k; i <= len(src)-n+k; {
		j := bytes.IndexByte(src[i:len(src)-n+k+1], c)
		if j < 0 {
			return -1
		}
		p := i + j - k
		if bytes.Equal(src[p:p+n], needle) {
			return p
		}
		i += j + 1
	}
	return -1
}

func rareOffset(needle []byte) int {
	best, bestScore := 0, 255
	for i, c := range needle {
		if s := byteFreq[c]; int(s) < bestScore {
			best, bestScore = i, int(s)
		}
	}
	return best
}

// byteFreq ranks how often a byte appears in English text and JSON. Low
// is rare. Only the order is important, not the values.
var byteFreq = func() (t [256]uint8) {
	for i := range t {
		t[i] = 40
	}
	for i := 'A'; i <= 'Z'; i++ {
		t[i] = 20
	}
	for i := '0'; i <= '9'; i++ {
		t[i] = 60
	}
	common := "etaoinsrhldcumfpgwybvkxjqz"
	for i, c := range []byte(common) {
		t[c] = uint8(200 - i*6)
	}
	for _, c := range []byte(" \n\r\t\",:{}[].") {
		t[c] = 220
	}
	for _, c := range []byte("_-/=+") {
		t[c] = 80
	}
	return
}()

func Contains(src, needle []byte) bool { return Index(src, needle) >= 0 }

// ReplaceAll appends src to dst, with each occurrence of pairs[i][0]
// replaced by pairs[i][1], in one left-to-right pass. The leftmost
// occurrence wins, and at the same start the longest wins. The order of
// pairs never decides. No byte of any occurrence survives. An occurrence
// that starts inside a replacement and runs past its end is covered too
// (see nextOverlap). counts[i], when non-nil, is incremented per replacement of
// pair i.
func ReplaceAll(dst, src []byte, pairs [][2][]byte, counts []int) []byte {
	maxLen := 0
	for _, p := range pairs {
		if len(p[0]) > maxLen {
			maxLen = len(p[0])
		}
	}
	dst, pos, _ := replaceUpTo(dst, src, len(src), 0, maxLen, pairs, counts, true)
	return append(dst, src[pos:]...)
}

// replaceUpTo replaces occurrences that start before safe. Bytes in
// src[:covered] were already covered by a replacement from an earlier read
// and are kept only so an overlapping occurrence that starts inside them
// and runs past covered can still be matched. It returns the updated dst,
// how many leading bytes of src the caller can discard, and how many bytes
// at the start of the kept tail are already covered (always < maxLen).
// final means no more input follows src.
func replaceUpTo(dst, src []byte, safe, covered, maxLen int, pairs [][2][]byte, counts []int, final bool) ([]byte, int, int) {
	if maxLen == 0 {
		if covered < safe {
			dst = append(dst, src[covered:safe]...)
			return dst, safe, 0
		}
		return dst, covered, 0
	}
	pos := covered
	var heads *[256]bool // built on the first hit; most bodies have none
	if pos > 0 {
		heads = headsOf(pairs)
		for {
			bi, be, pendingAt := nextOverlap(src, 0, pos, maxLen, pairs, heads, final)
			if pendingAt >= 0 {
				return dst, pendingAt, pos - pendingAt
			}
			if bi < 0 {
				break
			}
			r := pairs[bi][1]
			if len(r) == len(pairs[bi][0]) {
				r = r[len(r)-(be-pos):]
			}
			dst = append(dst, r...)
			if counts != nil {
				counts[bi]++
			}
			pos = be
		}
	}
	if pos < safe {
		var stack [16]int
		var next []int
		if len(pairs) <= len(stack) {
			next = stack[:len(pairs)]
		} else {
			next = make([]int, len(pairs))
		}
		for i, p := range pairs {
			next[i] = -1
			if len(p[0]) > 0 {
				if j := Index(src[pos:], p[0]); j >= 0 {
					next[i] = pos + j
				}
			}
		}
		for {
			best, bi := leftmost(next, pairs)
			if best < 0 || best >= safe {
				break
			}
			if heads == nil {
				heads = headsOf(pairs)
			}
			dst = append(dst, src[pos:best]...)
			dst = append(dst, pairs[bi][1]...)
			if counts != nil {
				counts[bi]++
			}
			pos = best + len(pairs[bi][0])
			for {
				oi, oe, pendingAt := nextOverlap(src, best+1, pos, maxLen, pairs, heads, final)
				if pendingAt >= 0 {
					return dst, pendingAt, pos - pendingAt
				}
				if oi < 0 {
					break
				}
				r := pairs[oi][1]
				if len(r) == len(pairs[oi][0]) {
					r = r[len(r)-(oe-pos):]
				}
				dst = append(dst, r...)
				if counts != nil {
					counts[oi]++
				}
				pos = oe
			}
			advance(next, src, pos, pairs)
		}
	}
	if pos < safe {
		dst = append(dst, src[pos:safe]...)
		pos = safe
	}
	return dst, pos, 0
}

// leftmost is the next occurrence in next: the lowest start, and at the
// same start the longest pattern. best is -1 when no occurrence is left.
func leftmost(next []int, pairs [][2][]byte) (best, bi int) {
	best, bi = -1, -1
	for i, n := range next {
		if n >= 0 && (best < 0 || n < best || (n == best && len(pairs[i][0]) > len(pairs[bi][0]))) {
			best, bi = n, i
		}
	}
	return best, bi
}

// advance finds the next occurrence again for each pattern whose last
// occurrence starts before pos. The replacement consumed that start.
func advance(next []int, src []byte, pos int, pairs [][2][]byte) {
	for i, n := range next {
		if n >= 0 && n < pos {
			next[i] = -1
			if j := Index(src[pos:], pairs[i][0]); j >= 0 {
				next[i] = pos + j
			}
		}
	}
}

// nextOverlap finds, from the left, the first occurrence that starts in
// [max(minStart, pos-maxLen+1), pos) and ends past pos, taking the longest
// pattern at that start. When !final and a pattern starting at s could run
// past len(src), it returns pendingAt = s so the caller can carry only
// src[s:] into the next read while emitting everything already covered.
func nextOverlap(src []byte, minStart, pos, maxLen int, pairs [][2][]byte, heads *[256]bool, final bool) (bi, be, pendingAt int) {
	s := minStart
	if lo := pos - maxLen + 1; lo > s {
		s = lo
	}
	for ; s < pos; s++ {
		if !heads[src[s]] {
			continue
		}
		bi, be = -1, pos
		for i, p := range pairs {
			n := len(p[0])
			if n == 0 {
				continue
			}
			e := s + n
			if e <= pos {
				continue
			}
			if e > len(src) {
				if !final && bytes.HasPrefix(p[0], src[s:]) {
					return -1, pos, s
				}
				continue
			}
			if e > be && bytes.HasPrefix(src[s:], p[0]) {
				bi, be = i, e
			}
		}
		if bi >= 0 {
			return bi, be, -1
		}
	}
	return -1, pos, -1
}

// headsOf is the set of bytes that live values start with. An occurrence
// can begin only on one of them, so cover and overlapAt skip all other
// offsets. A check of each offset of each hit against all values made a
// body full of hits run at a few MB/s with 64 enrolled values
// (BenchmarkScrubberDense). Real keys share a small number of first bytes
// that are rare inside a key. Thus almost all offsets are skipped.
func headsOf(pairs [][2][]byte) *[256]bool {
	var h [256]bool
	for _, p := range pairs {
		if len(p[0]) > 0 {
			h[p[0][0]] = true
		}
	}
	return &h
}

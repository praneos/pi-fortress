package dnsd

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pi-fortress/internal/nfq"
	"pi-fortress/internal/tlssni"
)

// fakeQueue is a substitute for the kernel queue. The test supplies the
// packets, and fakeQueue collects the verdicts.
type fakeQueue struct {
	mu       sync.Mutex
	verdicts map[uint32]fakeVerdict
	got      chan struct{}
}

type fakeVerdict struct {
	v    uint32
	mark uint32
	set  bool
}

func newFakeQueue() *fakeQueue {
	return &fakeQueue{verdicts: map[uint32]fakeVerdict{}, got: make(chan struct{}, 64)}
}

func (q *fakeQueue) Recv() (nfq.Packet, error) { return nfq.Packet{}, errors.New("not used") }
func (q *fakeQueue) Close() error              { return nil }
func (q *fakeQueue) Verdict(id, v uint32, mark *uint32) error {
	q.mu.Lock()
	fv := fakeVerdict{v: v}
	if mark != nil {
		fv.mark, fv.set = *mark, true
	}
	q.verdicts[id] = fv
	q.mu.Unlock()
	q.got <- struct{}{}
	return nil
}

// wait returns the verdict for id. It fails the test if no verdict comes.
func (q *fakeQueue) wait(t *testing.T, id uint32) fakeVerdict {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		q.mu.Lock()
		v, ok := q.verdicts[id]
		q.mu.Unlock()
		if ok {
			return v
		}
		select {
		case <-q.got:
		case <-deadline:
			t.Fatalf("no verdict for packet %d", id)
		}
	}
}

func (q *fakeQueue) none(t *testing.T, id uint32) {
	t.Helper()
	q.mu.Lock()
	defer q.mu.Unlock()
	if v, ok := q.verdicts[id]; ok {
		t.Fatalf("packet %d already has a verdict %+v; it should be held", id, v)
	}
}

// clientHello is the first message that crypto/tls sends for name. It is
// a real one, with a post-quantum key share, so its size is that of a
// browser.
func clientHello(t testing.TB, name string) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		tc := tls.Client(c, &tls.Config{ServerName: name})
		_ = tc.Handshake()
		c.Close()
	}()
	buf := make([]byte, 16<<10)
	var out []byte
	s.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, err := s.Read(buf)
		out = append(out, buf[:n]...)
		if len(out) >= 5 && len(out) >= 5+int(binary.BigEndian.Uint16(out[3:5])) || err != nil {
			return out
		}
	}
}

// tcp4 is a minimal IPv4 TCP packet from the phone to dst:443.
func tcp4(dst string, seq uint32, data []byte) []byte { return tcp4f(dst, seq, 0x10, data) }

func tcp4f(dst string, seq uint32, flags byte, data []byte) []byte {
	p := make([]byte, 40+len(data))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[9] = 6
	copy(p[12:16], netip.MustParseAddr("10.78.0.160").AsSlice())
	copy(p[16:20], netip.MustParseAddr(dst).AsSlice())
	binary.BigEndian.PutUint16(p[20:22], 50806)
	binary.BigEndian.PutUint16(p[22:24], 443)
	binary.BigEndian.PutUint32(p[24:28], seq)
	p[32] = 5 << 4
	p[33] = flags
	copy(p[40:], data)
	return p
}

type fakeResolve struct {
	mu    sync.Mutex
	asked []string
	src   []netip.Addr
	ans   map[string][]netip.Addr
	block map[string]bool
}

func (r *fakeResolve) resolve(_ context.Context, src netip.Addr, name string) ([]netip.Addr, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, name)
	r.src = append(r.src, src)
	if r.block[name] {
		return nil, true, nil
	}
	return r.ans[name], false, nil
}

func newTestCheck(t *testing.T, r *fakeResolve) (*sniCheck, *fakeQueue) {
	q := newFakeQueue()
	c := newSNICheck(q, r.resolve, []netip.Prefix{netip.MustParsePrefix("104.16.0.0/13")})
	c.logf = t.Logf
	c.wait = 200 * time.Millisecond
	return c, q
}

var hn = []netip.Addr{netip.MustParseAddr("209.216.230.207")}

// The phone on Private DNS opens HN by address. The house gets a query
// for the name that the phone sends, as if the phone asked. The name
// resolves to that address. The packet goes back into forward with the
// ok bits, and the rest of its mark (the WireGuard bypass bit) stays as
// it was.
func TestSNIAcceptsANameThatResolvesToTheAddress(t *testing.T) {
	r := &fakeResolve{ans: map[string][]netip.Addr{"news.ycombinator.com": hn}}
	c, q := newTestCheck(t, r)
	ctx := context.Background()
	c.packet(ctx, nfq.Packet{ID: 100, Payload: tcp4f("209.216.230.207", 999, tcpSYN, nil)})
	c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4("209.216.230.207", 1000, nil)})
	if v := q.wait(t, 1); v.v != nfq.Accept || v.set {
		t.Fatalf("a pending flow's empty ACK: %+v, want a plain accept", v)
	}
	c.packet(ctx, nfq.Packet{ID: 2, Mark: 0x1, Payload: tcp4("209.216.230.207", 1000, clientHello(t, "News.YCombinator.com"))})
	if v := q.wait(t, 2); v.v != nfq.Repeat || !v.set || v.mark != sniOK|0x1 {
		t.Fatalf("verdict %+v, want repeat with mark %#x", v, sniOK|0x1)
	}
	if len(r.asked) != 1 || r.asked[0] != "news.ycombinator.com" || r.src[0] != netip.MustParseAddr("10.78.0.160") {
		t.Fatalf("asked %v as %v, want news.ycombinator.com as the phone", r.asked, r.src)
	}
	// A packet of the same flow that was in the queue before the verdict
	// gets the same answer, without a second lookup.
	c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4("209.216.230.207", 3000, []byte("x"))})
	if v := q.wait(t, 3); v.mark != sniOK || len(r.asked) != 1 {
		t.Fatalf("late packet %+v after %d lookups", v, len(r.asked))
	}
}

// A ClientHello in two segments (a post-quantum key share makes it
// larger than one) stays held until the second segment arrives. This is
// also true when the second segment arrives first.
func TestSNIHoldsASplitClientHello(t *testing.T) {
	r := &fakeResolve{ans: map[string][]netip.Addr{"example.com": {netip.MustParseAddr("172.66.147.243")}}}
	c, q := newTestCheck(t, r)
	ctx := context.Background()
	hello := clientHello(t, "example.com")
	cut := len(hello) / 2
	c.packet(ctx, nfq.Packet{ID: 9, Payload: tcp4f("172.66.147.243", 4999, tcpSYN, nil)})
	if v := q.wait(t, 9); v.v != nfq.Accept {
		t.Fatalf("SYN: %+v", v)
	}
	c.packet(ctx, nfq.Packet{ID: 10, Payload: tcp4("172.66.147.243", 5000+uint32(cut), hello[cut:])})
	c.packet(ctx, nfq.Packet{ID: 11, Payload: tcp4("172.66.147.243", 5000, hello[:cut])})
	for _, id := range []uint32{10, 11} {
		if v := q.wait(t, id); v.mark != sniOK {
			t.Fatalf("packet %d: %+v", id, v)
		}
	}
	// And with only the first half, the check makes no decision yet.
	c2, q2 := newTestCheck(t, r)
	c2.packet(ctx, nfq.Packet{ID: 19, Payload: tcp4f("172.66.147.243", 6999, tcpSYN, nil)})
	c2.packet(ctx, nfq.Packet{ID: 20, Payload: tcp4("172.66.147.243", 7000, hello[:cut])})
	q2.none(t, 20)
	c2.packet(ctx, nfq.Packet{ID: 21, Payload: tcp4("172.66.147.243", 7000+uint32(cut), hello[cut:])})
	if v := q2.wait(t, 20); v.mark != sniOK {
		t.Fatalf("held half: %+v", v)
	}
}

// A retransmit can carry more data than the first send from the same
// sequence number: the client joins the segments that are not yet
// acknowledged. The longer copy replaces the shorter one.
func TestSNIKeepsTheLongerRetransmit(t *testing.T) {
	r := &fakeResolve{ans: map[string][]netip.Addr{"example.com": {netip.MustParseAddr("172.66.147.243")}}}
	c, q := newTestCheck(t, r)
	ctx := context.Background()
	hello := clientHello(t, "example.com")
	cut := len(hello) / 2
	c.packet(ctx, nfq.Packet{ID: 9, Payload: tcp4f("172.66.147.243", 4999, tcpSYN, nil)})
	q.wait(t, 9)
	c.packet(ctx, nfq.Packet{ID: 10, Payload: tcp4("172.66.147.243", 5000, hello[:cut])})
	q.none(t, 10)
	c.packet(ctx, nfq.Packet{ID: 11, Payload: tcp4("172.66.147.243", 5000, hello)})
	for _, id := range []uint32{10, 11} {
		if v := q.wait(t, id); v.mark != sniOK {
			t.Fatalf("packet %d: %+v", id, v)
		}
	}
	// A longer retransmit that changes the bytes it repeats is refused. The
	// server keeps the first bytes, so the check would read a name that the
	// server does not get.
	c2, q2 := newTestCheck(t, r)
	first := clientHello(t, "evil.example")[:cut]
	c2.packet(ctx, nfq.Packet{ID: 19, Payload: tcp4f("172.66.147.243", 6999, tcpSYN, nil)})
	c2.packet(ctx, nfq.Packet{ID: 20, Payload: tcp4("172.66.147.243", 7000, first)})
	q2.none(t, 20)
	c2.packet(ctx, nfq.Packet{ID: 21, Payload: tcp4("172.66.147.243", 7000, hello)})
	if v := q2.wait(t, 21); v.v != nfq.Drop {
		t.Fatalf("changed retransmit: %+v, want a drop", v)
	}
	if v := q2.wait(t, 20); v.mark != sniBad {
		t.Fatalf("held first copy: %+v, want the bad mark", v)
	}
	if len(r.asked) != 1 {
		t.Fatalf("asked %v, want only the first flow's lookup", r.asked)
	}
}

// A new connection on the same addresses and ports, inside sniDone, is
// checked again. It does not get the verdict of the old connection.
func TestSNIChecksANewConnectionOnTheSamePorts(t *testing.T) {
	ip := netip.MustParseAddr("172.66.147.243")
	r := &fakeResolve{
		ans:   map[string][]netip.Addr{"example.com": {ip}},
		block: map[string]bool{"tracker.example": true},
	}
	c, q := newTestCheck(t, r)
	ctx := context.Background()
	c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(ip.String(), 4999, tcpSYN, nil)})
	q.wait(t, 1)
	c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4(ip.String(), 5000, clientHello(t, "example.com"))})
	if v := q.wait(t, 2); v.mark != sniOK {
		t.Fatalf("first connection: %+v", v)
	}
	c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4f(ip.String(), 90000, tcpSYN, nil)})
	if v := q.wait(t, 3); v.v != nfq.Accept || v.set {
		t.Fatalf("new SYN: %+v, want a plain accept", v)
	}
	c.packet(ctx, nfq.Packet{ID: 4, Payload: tcp4(ip.String(), 90001, clientHello(t, "tracker.example"))})
	if v := q.wait(t, 4); v.mark != sniBad {
		t.Fatalf("second connection with a blocked name: %+v, want the bad mark", v)
	}
}

// A SYN that carries data (TCP Fast Open) also starts a new check, and its
// data is the start of the stream.
func TestSNIChecksASYNWithData(t *testing.T) {
	ip := netip.MustParseAddr("172.66.147.243")
	r := &fakeResolve{
		ans:   map[string][]netip.Addr{"example.com": {ip}},
		block: map[string]bool{"tracker.example": true},
	}
	ctx := context.Background()
	c, q := newTestCheck(t, r)
	c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(ip.String(), 4999, tcpSYN, clientHello(t, "example.com"))})
	if v := q.wait(t, 1); v.mark != sniOK {
		t.Fatalf("Fast Open SYN: %+v, want the ok mark", v)
	}
	c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4f(ip.String(), 90000, tcpSYN, clientHello(t, "tracker.example"))})
	if v := q.wait(t, 2); v.mark != sniBad {
		t.Fatalf("Fast Open SYN of a new connection with a blocked name: %+v, want the bad mark", v)
	}
}

// Only the first SYN, before any data, sets the start of the stream. A
// later SYN with a different sequence number is refused. A retransmit of
// the first SYN is not.
func TestSNIRefusesASYNThatMovesTheStream(t *testing.T) {
	ip := netip.MustParseAddr("172.66.147.243")
	r := &fakeResolve{ans: map[string][]netip.Addr{"example.com": {ip}}}
	hello := clientHello(t, "example.com")
	cut := len(hello) / 2
	ctx := context.Background()

	c, q := newTestCheck(t, r)
	c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(ip.String(), 4999, tcpSYN, nil)})
	q.wait(t, 1)
	c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4f(ip.String(), 4999, tcpSYN, nil)})
	if v := q.wait(t, 2); v.v != nfq.Accept || v.set {
		t.Fatalf("retransmitted SYN: %+v, want a plain accept", v)
	}
	c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4(ip.String(), 5000, hello[:cut])})
	q.none(t, 3)
	c.packet(ctx, nfq.Packet{ID: 4, Payload: tcp4f(ip.String(), 9999, tcpSYN, nil)})
	if v := q.wait(t, 4); v.v != nfq.Drop {
		t.Fatalf("second SYN: %+v, want a drop", v)
	}
	if v := q.wait(t, 3); v.mark != sniBad {
		t.Fatalf("held data after a second SYN: %+v, want the bad mark", v)
	}
	if len(r.asked) != 0 {
		t.Fatalf("asked %v, want no lookup", r.asked)
	}
}

// A segment that repeats a held byte from a different sequence number, with
// a different value, is refused. The check and the server could otherwise
// read different names.
func TestSNIRefusesAnOverlapThatChangesHeldData(t *testing.T) {
	ip := netip.MustParseAddr("172.66.147.243")
	r := &fakeResolve{ans: map[string][]netip.Addr{"example.com": {ip}}}
	hello := clientHello(t, "example.com")
	other := clientHello(t, "blocked.example")
	cut := 50
	c, q := newTestCheck(t, r)
	ctx := context.Background()
	c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(ip.String(), 4999, tcpSYN, nil)})
	q.wait(t, 1)
	c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4(ip.String(), 5000+uint32(cut), other[cut:])})
	q.none(t, 2)
	c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4(ip.String(), 5000, hello)})
	if v := q.wait(t, 3); v.v != nfq.Drop {
		t.Fatalf("overlapping segment: %+v, want a drop", v)
	}
	if v := q.wait(t, 2); v.mark != sniBad {
		t.Fatalf("held segment: %+v, want the bad mark", v)
	}
	if len(r.asked) != 0 {
		t.Fatalf("asked %v, want no lookup", r.asked)
	}
}

// A connection that is open but has no data yet (a preconnect) is logged
// as such, with its source port. A refusal that the rate limit holds back
// is counted on the next line.
func TestSNILogSaysWhy(t *testing.T) {
	c, q := newTestCheck(t, &fakeResolve{})
	var mu sync.Mutex
	var lines []string
	c.logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	clock := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	ctx := context.Background()
	c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f("198.51.100.7", 4999, tcpSYN, nil)})
	q.wait(t, 1)
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(lines)
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	key := func(port uint16) sniFlowKey {
		return sniFlowKey{netip.AddrPortFrom(netip.MustParseAddr("10.78.0.160"), port), netip.MustParseAddrPort("198.51.100.7:443")}
	}
	for _, p := range []uint16{2, 3} {
		c.mu.Lock()
		f := &sniFlow{timer: time.NewTimer(time.Hour)}
		c.flows[key(p)] = f
		c.mu.Unlock()
		c.decide(key(p), f, sniBad, "test")
	}
	mu.Lock()
	clock = clock.Add(time.Second)
	mu.Unlock()
	c.mu.Lock()
	f := &sniFlow{timer: time.NewTimer(time.Hour)}
	c.flows[key(4)] = f
	c.mu.Unlock()
	c.decide(key(4), f, sniBad, "test")
	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"pf dns: sni: 10.78.0.160:50806 -> 198.51.100.7:443 refused: no data in time",
		"pf dns: sni: 10.78.0.160:4 -> 198.51.100.7:443 refused: test (and 2 more refused since the last line)",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("log:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func TestSNIRefuses(t *testing.T) {
	r := &fakeResolve{
		ans: map[string][]netip.Addr{
			"example.com":        {netip.MustParseAddr("172.66.147.243")},
			"cdn.example":        {netip.MustParseAddr("151.101.1.10")},
			"cloudflare-ech.com": {netip.MustParseAddr("104.18.10.10")},
		},
		block: map[string]bool{"tracker.example": true},
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name, dst string
		data      []byte
		want      uint32
	}{
		{"blocked name", "203.0.113.9", clientHello(t, "tracker.example"), sniBad},
		{"name for another address", "198.51.100.7", clientHello(t, "example.com"), sniBad},
		{"a CDN's neighbour address", "151.101.1.77", clientHello(t, "cdn.example"), sniOK},
		{"not TLS", "198.51.100.7", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), sniBad},
		{"unresolvable", "198.51.100.7", clientHello(t, "nothing.example"), sniBad},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, q := newTestCheck(t, r)
			c.packet(ctx, nfq.Packet{ID: 100, Payload: tcp4f(tc.dst, 0, tcpSYN, nil)})
			c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4(tc.dst, 1, tc.data)})
			if v := q.wait(t, 1); v.v != nfq.Repeat || v.mark != tc.want {
				t.Fatalf("verdict %+v, want mark %#x", v, tc.want)
			}
		})
	}
}

// The WhatsApp chat protocol ("WA" and a Noise handshake, not TLS) passes
// into the opaque ranges (the Meta ranges, HOUSE_ALLOW_WHATSAPP) and
// nowhere else. The check still judges a TLS flow into these ranges by
// its name. It never reads a malformed TLS start as an opaque protocol.
func TestSNIOpaqueRanges(t *testing.T) {
	r := &fakeResolve{block: map[string]bool{"connect.facebook.net": true}}
	wa := []byte("WA\x06\x03\x00\x00\x24\x12\x22\x1a\x20")
	ctx := context.Background()
	for _, tc := range []struct {
		name, dst string
		opaque    bool
		data      []byte
		want      uint32
	}{
		{"WhatsApp into Meta", "57.144.15.33", true, wa, sniOK},
		{"WhatsApp outside Meta", "198.51.100.7", true, wa, sniBad},
		{"toggle off", "57.144.15.33", false, wa, sniBad},
		{"blocked name into Meta", "57.144.15.33", true, clientHello(t, "connect.facebook.net"), sniBad},
		{"malformed TLS into Meta", "57.144.15.33", true, []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x02, 0, 0, 1, 0}, sniBad},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, q := newTestCheck(t, r)
			if tc.opaque {
				c.opaque = []netip.Prefix{netip.MustParsePrefix("57.144.0.0/14")}
			}
			c.packet(ctx, nfq.Packet{ID: 100, Payload: tcp4f(tc.dst, 0, tcpSYN, nil)})
			c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4(tc.dst, 1, tc.data)})
			if v := q.wait(t, 1); v.v != nfq.Repeat || v.mark != tc.want {
				t.Fatalf("verdict %+v, want mark %#x", v, tc.want)
			}
		})
	}
}

// The check refuses a flow that never finishes its ClientHello when the
// wait ends. It does not hold the flow forever.
func TestSNIGivesUpOnAnUnfinishedHello(t *testing.T) {
	c, q := newTestCheck(t, &fakeResolve{})
	hello := clientHello(t, "example.com")
	c.packet(context.Background(), nfq.Packet{ID: 100, Payload: tcp4f("198.51.100.7", 0, tcpSYN, nil)})
	c.packet(context.Background(), nfq.Packet{ID: 1, Payload: tcp4("198.51.100.7", 1, hello[:100])})
	q.none(t, 1)
	if v := q.wait(t, 1); v.mark != sniBad {
		t.Fatalf("verdict %+v after the wait", v)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.flows) != 0 {
		t.Fatalf("%d flows still held", len(c.flows))
	}
}

func TestParseTCP4(t *testing.T) {
	key, seq, flags, data, ok := parseTCP4(tcp4f("209.216.230.207", 42, tcpSYN, []byte("hi")))
	if !ok || seq != 42 || flags != tcpSYN || string(data) != "hi" || key.dst != netip.MustParseAddrPort("209.216.230.207:443") || key.src != netip.MustParseAddrPort("10.78.0.160:50806") {
		t.Fatalf("%v %d %q %v", key, seq, data, ok)
	}
	for _, bad := range [][]byte{nil, make([]byte, 19), tcp4("1.2.3.4", 1, nil)[:30]} {
		if _, _, _, _, ok := parseTCP4(bad); ok {
			t.Fatalf("parsed %x", bad)
		}
	}
	udp := tcp4("1.2.3.4", 1, nil)
	udp[9] = 17
	if _, _, _, _, ok := parseTCP4(udp); ok {
		t.Fatal("parsed UDP as TCP")
	}
}

// ECH shows only the public name of the provider, so the check cannot
// match the address to the real name. The flow passes inside the
// published ranges of the provider and nowhere else.
func TestSNIJudgesECHByRange(t *testing.T) {
	r := &fakeResolve{ans: map[string][]netip.Addr{"cloudflare-ech.com": {netip.MustParseAddr("104.18.10.10")}}}
	c, _ := newTestCheck(t, r)
	key := func(dst string) sniFlowKey {
		return sniFlowKey{netip.MustParseAddrPort("10.78.0.160:1"), netip.AddrPortFrom(netip.MustParseAddr(dst), 443)}
	}
	h := tlssni.Hello{ServerName: "cloudflare-ech.com", ECH: true}
	if m, why := c.judge(context.Background(), key("104.21.3.4"), h); m != sniOK {
		t.Fatalf("ECH inside the ranges refused: %s", why)
	}
	if m, _ := c.judge(context.Background(), key("198.51.100.7"), h); m != sniBad {
		t.Fatal("ECH outside the ranges accepted")
	}
}

// Chrome and Firefox send a GREASE encrypted_client_hello extension when
// the site has no ECH config, so the hello carries the real name and
// tlssni reports ECH. The /24 rule comes before the ECH ranges, so such a
// flow to a neighbour of an answer passes, as a plain hello does. An ECH
// flow outside both still fails, and the outer name must still resolve
// and not be blocked.
func TestSNISlash24BeforeECHRanges(t *testing.T) {
	r := &fakeResolve{
		ans: map[string][]netip.Addr{
			"news.example":       {netip.MustParseAddr("151.101.1.10")},
			"cloudflare-ech.com": {netip.MustParseAddr("104.18.10.10")},
		},
		block: map[string]bool{"tracker.example": true},
	}
	c, _ := newTestCheck(t, r)
	ctx := context.Background()
	key := func(dst string) sniFlowKey {
		return sniFlowKey{netip.MustParseAddrPort("10.78.0.160:1"), netip.AddrPortFrom(netip.MustParseAddr(dst), 443)}
	}
	grease := tlssni.Hello{ServerName: "news.example", ECH: true}
	if m, why := c.judge(ctx, key("151.101.1.77"), grease); m != sniOK {
		t.Fatalf("a GREASE hello to the /24 of an answer, outside the ECH ranges, refused: %s", why)
	}
	m, why := c.judge(ctx, key("198.51.100.7"), grease)
	if m != sniBad || !strings.Contains(why, "outside the /24 of its answers and the ECH ranges") {
		t.Fatalf("an ECH hello outside the /24 and the ECH ranges: %#x %q", m, why)
	}
	// A real ECH flow: the ranges still pass it. A blocked outer name
	// passes nowhere, and a name with no answer has no /24.
	if m, why := c.judge(ctx, key("104.21.3.4"), tlssni.Hello{ServerName: "cloudflare-ech.com", ECH: true}); m != sniOK {
		t.Fatalf("ECH inside the ranges refused: %s", why)
	}
	if m, _ := c.judge(ctx, key("104.21.3.4"), tlssni.Hello{ServerName: "tracker.example", ECH: true}); m != sniBad {
		t.Fatal("ECH with a blocked outer name accepted")
	}
	if m, _ := c.judge(ctx, key("151.101.1.77"), tlssni.Hello{ServerName: "nothing.example", ECH: true}); m != sniBad {
		t.Fatal("ECH with an outer name that has no answer accepted outside the ECH ranges")
	}
	// An unrelated domain whose answers are outside the ECH ranges cannot
	// reach the ECH ranges by setting the ECH extension.
	if m, _ := c.judge(ctx, key("104.21.3.4"), grease); m != sniBad {
		t.Fatal("ECH with an outer name outside the ECH ranges accepted into the ECH ranges")
	}
}

// Non-public answers are dropped before exact, /24 and ECH checks.
func TestSNIIgnoresNonPublicResolvedAddresses(t *testing.T) {
	r := &fakeResolve{
		ans: map[string][]netip.Addr{
			"priv.example":  {netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("100.64.0.5")},
			"mixed.example": {netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("151.101.1.10")},
		},
	}
	c, _ := newTestCheck(t, r)
	ctx := context.Background()
	key := func(dst string) sniFlowKey {
		return sniFlowKey{netip.MustParseAddrPort("10.78.0.160:1"), netip.AddrPortFrom(netip.MustParseAddr(dst), 443)}
	}
	for _, dst := range []string{"10.0.0.1", "10.0.0.99", "104.21.3.4"} {
		for _, ech := range []bool{false, true} {
			if m, _ := c.judge(ctx, key(dst), tlssni.Hello{ServerName: "priv.example", ECH: ech}); m != sniBad {
				t.Errorf("priv.example to %s (ECH %v) accepted", dst, ech)
			}
		}
	}
	if m, _ := c.judge(ctx, key("10.0.0.99"), tlssni.Hello{ServerName: "mixed.example"}); m != sniBad {
		t.Fatal("mixed.example matched the /24 of a private answer")
	}
	if m, why := c.judge(ctx, key("151.101.1.77"), tlssni.Hello{ServerName: "mixed.example"}); m != sniOK {
		t.Fatalf("mixed.example public /24 refused: %s", why)
	}
}

// A name with no address (NXDOMAIN, an empty answer, a SERVFAIL reply:
// no address and no error) passes nowhere: not into the ECH ranges with
// ECH, a GREASE ECH extension or none. A name that the house gave for
// that address in the last day still passes by that memory.
func TestSNINameWithNoAddressIsRefused(t *testing.T) {
	r := &fakeResolve{ans: map[string][]netip.Addr{"gone.example": nil}}
	c, _ := newTestCheck(t, r)
	ctx := context.Background()
	key := func(dst string) sniFlowKey {
		return sniFlowKey{netip.MustParseAddrPort("10.78.0.160:1"), netip.AddrPortFrom(netip.MustParseAddr(dst), 443)}
	}
	for _, dst := range []string{"104.21.3.4", "198.51.100.7"} {
		for _, ech := range []bool{true, false} {
			for _, name := range []string{"gone.example", "nothing.example"} {
				m, why := c.judge(ctx, key(dst), tlssni.Hello{ServerName: name, ECH: ech})
				if m != sniBad || why != name+" has no address" {
					t.Errorf("%s to %s (ECH %v): %#x %q, want a refusal for no address", name, dst, ech, m, why)
				}
			}
		}
	}
	c.seen = func(name string, addr netip.Addr) bool {
		return name == "gone.example" && addr == netip.MustParseAddr("198.51.100.7")
	}
	if m, why := c.judge(ctx, key("198.51.100.7"), tlssni.Hello{ServerName: "gone.example"}); m != sniOK {
		t.Fatalf("a name with an answer of the last day for this address refused: %s", why)
	}
}

// After a long idle, a device opens a flow with an expired answer. The CDN
// has moved the name to a different range, so the answer now does not
// match. The address that the same name resolved to before still passes.
// The memory is bound to the name, and a block now wins over it.
func TestSNIAcceptsAnAddressTheNameResolvedToBefore(t *testing.T) {
	old, now := netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.9")
	r := &fakeResolve{
		ans:   map[string][]netip.Addr{"x.example": {now}, "other.example": {now}},
		block: map[string]bool{"gone.example": true},
	}
	c, _ := newTestCheck(t, r)
	key := sniFlowKey{netip.MustParseAddrPort("10.78.0.160:1"), netip.AddrPortFrom(old, 443)}
	judge := func(name string) uint32 {
		m, _ := c.judge(context.Background(), key, tlssni.Hello{ServerName: name})
		return m
	}
	if judge("x.example") != sniBad {
		t.Fatal("an address in a different /24 passed with no memory")
	}
	c.seen = func(name string, addr netip.Addr) bool {
		return (name == "x.example" || name == "gone.example") && addr == old
	}
	if judge("x.example") != sniOK {
		t.Fatal("the address that x.example resolved to before was refused")
	}
	if judge("other.example") != sniBad {
		t.Fatal("the memory of x.example opened the address for other.example")
	}
	if judge("gone.example") != sniBad {
		t.Fatal("a name that is blocked now passed by its memory")
	}
}

// The resolver remembers the upstream answers of a segment with the SNI
// check under the name that was asked, in any case, for sniSeenFor. A
// segment without the check remembers nothing.
func TestResolverRemembersAnswersForTheSNICheck(t *testing.T) {
	up := newUpstream(t, map[string][4]byte{"x.example": {198, 51, 100, 7}}, nil, 60)
	clock := time.Unix(1_800_000_000, 0)
	phone, addr := netip.MustParseAddr("10.78.0.160"), netip.MustParseAddr("198.51.100.7")
	ask := func(name, ip string, queue uint16) *Server {
		srv, err := New(Config{
			NFTTable: "inet fortress",
			NFT:      &fakeNFT{},
			Now:      func() time.Time { return clock },
			Segments: []Segment{{
				Name: name, Iface: "lo", IP: netip.MustParseAddr(ip),
				Upstream: up.addr(), NFTSet: "resolved_" + name + "_v4", SNIQueue: queue,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if addrs, _, err := srv.sniResolver(srv.segs[0])(context.Background(), phone, "x.example"); err != nil || len(addrs) != 1 {
			t.Fatalf("x.example: %v %v", addrs, err)
		}
		return srv
	}
	house := ask("house", "127.0.0.2", 1)
	desk := ask("desk", "127.0.0.3", 0)
	if !house.seen.has("house", "X.Example.", addr, clock) {
		t.Fatal("the house did not remember the answer under the name in any case")
	}
	if house.seen.has("house", "other.example", addr, clock) {
		t.Fatal("the answer was remembered for a different name")
	}
	if desk.seen.has("desk", "x.example", addr, clock) {
		t.Fatal("a segment without the SNI check remembered the answer")
	}
	if house.seen.has("house", "x.example", addr, clock.Add(sniSeenFor)) {
		t.Fatal("the answer was remembered after sniSeenFor")
	}
}

// Each segment has its own bound. When one segment is full of live
// entries, it forgets its oldest half. The newest entries of that segment
// and all entries of the other segments stay.
func TestSeenAnswersEvictsTheOldestOfOneSegment(t *testing.T) {
	var m seenAnswers
	start := time.Unix(1_800_000_000, 0)
	a := netip.MustParseAddr("198.51.100.7")
	m.add("desk", "desk.example", []netip.Addr{a}, start)
	now := start
	for i := range seenTrack {
		now = start.Add(time.Duration(i) * time.Millisecond)
		m.add("house", fmt.Sprintf("n%d.example", i), []netip.Addr{a}, now)
	}
	if !m.has("house", "n0.example", a, now) {
		t.Fatal("an entry was lost before the segment was full")
	}
	m.add("house", "last.example", []netip.Addr{a}, now)
	switch {
	case m.has("house", "n0.example", a, now):
		t.Fatal("the oldest entry of the full segment stayed")
	case !m.has("house", fmt.Sprintf("n%d.example", seenTrack-1), a, now):
		t.Fatal("the newest old entry of the full segment was lost")
	case !m.has("house", "last.example", a, now):
		t.Fatal("the new entry was lost")
	case !m.has("desk", "desk.example", a, now):
		t.Fatal("a full house cleared an entry of the desk")
	}
	if got := m.n["house"]; got > seenTrack/2+1 || got != countSeg(&m, "house") {
		t.Fatalf("house count %d (table %d), want about half of %d", got, countSeg(&m, "house"), seenTrack)
	}
}

func countSeg(m *seenAnswers, seg string) int {
	n := 0
	for k := range m.at {
		if k.seg == seg {
			n++
		}
	}
	return n
}

// The shadow query uses the pipeline of the segment, not a separate
// lookup. A sinkholed name comes back blocked and does not reach the
// upstream. A forwarded name goes into the resolved set of the segment
// and into its query log, under the address of the device.
func TestSNIResolverIsTheSegmentsOwnLookup(t *testing.T) {
	dir := t.TempDir()
	sink := filepath.Join(dir, "house.conf")
	if err := os.WriteFile(sink, []byte("address=/tracker.example/0.0.0.0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	up := newUpstream(t, map[string][4]byte{"news.ycombinator.com": {209, 216, 230, 207}}, nil, 60)
	nft := &fakeNFT{}
	log := filepath.Join(dir, "house.log")
	srv, err := New(Config{
		NFTTable: "inet fortress",
		NFT:      nft,
		Segments: []Segment{{
			Name: "house", Iface: "lo", IP: netip.MustParseAddr("127.0.0.2"),
			Upstream: up.addr(), NFTSet: "resolved_house_v4", SinkholeFiles: []string{sink},
			LogPath: log,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.OpenLogs(); err != nil {
		t.Fatal(err)
	}
	resolve := srv.sniResolver(srv.segs[0])
	phone := netip.MustParseAddr("10.78.0.160")
	ctx := context.Background()

	addrs, blocked, err := resolve(ctx, phone, "news.ycombinator.com")
	if err != nil || blocked || len(addrs) != 1 || addrs[0] != hn[0] {
		t.Fatalf("news.ycombinator.com: %v %v %v", addrs, blocked, err)
	}
	if _, blocked, err := resolve(ctx, phone, "tracker.example"); err != nil || !blocked {
		t.Fatalf("a sinkholed name was not reported blocked: %v %v", blocked, err)
	}
	srv.CloseLogs()
	nft.mu.Lock()
	sets, adds := nft.sets, nft.adds
	nft.mu.Unlock()
	if len(sets) != 1 || sets[0] != "resolved_house_v4" || len(adds) != 1 || adds[0][0] != hn[0] {
		t.Fatalf("resolved set writes %v %v, want HN's address in resolved_house_v4 only", sets, adds)
	}
	raw, _ := os.ReadFile(log)
	if !strings.Contains(string(raw), "10.78.0.160") || !strings.Contains(string(raw), "news.ycombinator.com") {
		t.Fatalf("the shadow query is not in the house log under the device:\n%s", raw)
	}
}

// Before, each decide swept the verdicts kept for late packets with a
// scan of the full map. Only the number of flows that decide in sniDone
// limited the map. Thus a house that opened flows fast enough made each
// verdict cost the full table. Now the table has a cap, and a sweep
// occurs a maximum of one time each second.
func TestSNIDoneIsBoundedAndSweptOnATimer(t *testing.T) {
	c, _ := newTestCheck(t, &fakeResolve{})
	clk := &volClock{t: time.Date(2026, 10, 5, 10, 0, 0, 0, time.UTC)}
	c.now = clk.now
	decide := func(i int) {
		key := sniFlowKey{
			src: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 78, byte(i >> 8), byte(i)}), uint16(i)),
			dst: netip.MustParseAddrPort("209.216.230.207:443"),
		}
		c.mu.Lock()
		f := &sniFlow{timer: time.AfterFunc(time.Hour, func() {})}
		c.flows[key] = f
		c.mu.Unlock()
		c.decide(key, f, sniOK, "")
	}
	for i := range 3 * sniMaxDone {
		decide(i)
		if i%997 == 0 {
			clk.add(time.Millisecond)
		}
	}
	if n := len(c.done); n > sniMaxDone {
		t.Fatalf("done holds %d verdicts, over its cap of %d", n, sniMaxDone)
	}
	clk.add(sniDone)
	decide(0)
	if n := len(c.done); n != 1 {
		t.Fatalf("after every verdict expired: %d left", n)
	}
}

// A judge of an old flow can finish after a new connection on the same
// addresses and ports has started. Its verdict is for the name of the old
// flow. It must not release the ClientHello of the new one.
func TestSNILateVerdictLeavesANewFlowAlone(t *testing.T) {
	q := newFakeQueue()
	dst := "203.0.113.9"
	slow, slowDone, blocked := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c := newSNICheck(q, func(_ context.Context, _ netip.Addr, name string) ([]netip.Addr, bool, error) {
		if name == "allowed.example" {
			defer close(slowDone)
			<-slow
			return []netip.Addr{netip.MustParseAddr(dst)}, false, nil
		}
		<-blocked
		return nil, true, nil
	}, nil)
	ctx := context.Background()
	c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(dst, 1000, 0x02, nil)})
	c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4(dst, 1001, clientHello(t, "allowed.example"))})
	// A SYN that moves the start refuses the first flow while its judge waits.
	c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4f(dst, 5000, 0x02, nil)})
	if v := q.wait(t, 2); v.mark&sniBits != sniBad {
		t.Fatalf("first flow: %+v", v)
	}
	c.packet(ctx, nfq.Packet{ID: 4, Payload: tcp4f(dst, 9000, 0x02, nil)})
	c.packet(ctx, nfq.Packet{ID: 5, Payload: tcp4(dst, 9001, clientHello(t, "blocked.example"))})
	close(slow)
	<-slowDone
	time.Sleep(50 * time.Millisecond) // the old judge calls decide
	q.none(t, 5)
	close(blocked)
	if v := q.wait(t, 5); v.mark&sniBits != sniBad {
		t.Fatalf("blocked.example on the new flow: %+v", v)
	}
}

// The name lookups of the check are bounded: a flow that comes when all
// slots are in use is refused at once. run returns only after the
// lookups that it started are done.
func TestSNIJudgesAreBoundedAndAwaited(t *testing.T) {
	q := newFakeQueue()
	dst := "203.0.113.9"
	release := make(chan struct{})
	c := newSNICheck(q, func(context.Context, netip.Addr, string) ([]netip.Addr, bool, error) {
		<-release
		return []netip.Addr{netip.MustParseAddr(dst)}, false, nil
	}, nil)
	c.slots = make(chan struct{}, 1)
	var why string // the decide that logs is synchronous here
	c.logf = func(format string, args ...any) { why = fmt.Sprintf(format, args...) }
	ctx := context.Background()
	c.packet(ctx, nfq.Packet{ID: 100, Payload: tcp4f(dst, 999, tcpSYN, nil)})
	c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4(dst, 1000, clientHello(t, "a.example"))})
	q.none(t, 1)
	// Another source port: a second flow.
	secondSYN, second := tcp4f(dst, 1999, tcpSYN, nil), tcp4(dst, 2000, clientHello(t, "b.example"))
	secondSYN[21]++
	second[21]++
	c.packet(ctx, nfq.Packet{ID: 101, Payload: secondSYN})
	c.packet(ctx, nfq.Packet{ID: 2, Payload: second})
	if v := q.wait(t, 2); v.mark&sniBits != sniBad {
		t.Fatalf("flow over the cap: %+v", v)
	}
	if !strings.Contains(why, "too many name lookups") {
		t.Fatalf("refused for %q, want the lookup cap", why)
	}
	ran := make(chan struct{})
	go func() { c.run(ctx); close(ran) }() // Recv fails at once
	select {
	case <-ran:
		t.Fatal("run returned while a lookup was in progress")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-ran
	if v := q.wait(t, 1); v.mark&sniBits != sniOK {
		t.Fatalf("first flow: %+v", v)
	}
}

// Only the SYN gives the start of a stream. A flow that timed out with no
// data held gave its verdict to no packet. After the check forgets that
// verdict, a segment from the middle of the stream must not start a new
// flow there: the server would read the bytes before it, which the check
// never saw.
func TestSNIRefusesDataWithNoSYN(t *testing.T) {
	dst := "209.216.230.207"
	c, q := newTestCheck(t, &fakeResolve{ans: map[string][]netip.Addr{"news.ycombinator.com": hn}})
	clk := &volClock{t: time.Date(2026, 10, 24, 10, 0, 0, 0, time.UTC)}
	c.now = clk.now
	c.wait = 10 * time.Millisecond
	ctx := context.Background()
	c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(dst, 999, tcpSYN, nil)})
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(time.Millisecond) {
		c.mu.Lock()
		n := len(c.flows)
		c.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the flow did not time out")
		}
	}
	clk.add(sniDone + time.Second)
	c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4(dst, 1300, clientHello(t, "news.ycombinator.com"))})
	if v := q.wait(t, 2); v.mark != sniBad {
		t.Fatalf("data from the middle of the stream: %+v, want the bad mark", v)
	}
}

// A restart of pf dns (each apply does one) starts a new check with no
// flows. A flow that the old check passed keeps its verdict in the
// conntrack mark and does not come to the queue again (render,
// TestHouseSNIVerdictComesOnlyFromPFDNS). A flow in the middle of its check
// does. When the old queue closes, the kernel drops the packets that it
// held, and the client sends its ClientHello again. The new check did not
// see the SYN. Thus it refuses the data at once, with no lookup, and the
// log says why. An empty ACK still passes, because the check examines only
// data.
func TestSNIRestartRefusesAFlowInProgress(t *testing.T) {
	dst := "209.216.230.207"
	r := &fakeResolve{ans: map[string][]netip.Addr{"news.ycombinator.com": hn}}
	hello := clientHello(t, "news.ycombinator.com")
	ctx := context.Background()
	old, oldQ := newTestCheck(t, r)
	old.logf = func(string, ...any) {} // its timer can fire after the test
	old.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(dst, 999, tcpSYN, nil)})
	oldQ.wait(t, 1)
	old.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4(dst, 1000, hello[:len(hello)/2])})
	oldQ.none(t, 2)

	c, q := newTestCheck(t, r)
	var mu sync.Mutex
	var lines []string
	c.logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4(dst, 1000, nil)})
	if v := q.wait(t, 3); v.v != nfq.Accept || v.set {
		t.Fatalf("empty ACK after the restart: %+v, want a plain accept", v)
	}
	c.packet(ctx, nfq.Packet{ID: 4, Mark: 0x1, Payload: tcp4(dst, 1000, hello)})
	if v := q.wait(t, 4); v.v != nfq.Repeat || v.mark != sniBad|0x1 {
		t.Fatalf("ClientHello again after the restart: %+v, want repeat with mark %#x", v, sniBad|0x1)
	}
	r.mu.Lock()
	asked := len(r.asked)
	r.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	want := "pf dns: sni: 10.78.0.160:50806 -> 209.216.230.207:443 refused: data with no SYN before it"
	if asked != 0 || len(lines) != 1 || lines[0] != want {
		t.Fatalf("%d lookups, log %q; want none and %q", asked, lines, want)
	}
}

// Two sequence numbers 2^31 apart compare as before each other both ways.
// A segment far from the start of the stream is refused before the check
// compares it with the held data.
func TestSNIRefusesASegmentFarFromTheStart(t *testing.T) {
	dst := "198.51.100.7"
	for _, seq := range []uint32{1 + 1<<31, 1 + sniMaxBytes, 0, 1 + sniMaxBytes - 4} {
		c, q := newTestCheck(t, &fakeResolve{})
		ctx := context.Background()
		c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(dst, 0, tcpSYN, nil)})
		c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4(dst, seq, []byte("12345678"))})
		// Data at the start, at once. The flow is gone, so this is late data
		// of a refused flow. Before, it was compared with the far segment.
		c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4(dst, 1, []byte("x"))})
		if v := q.wait(t, 2); v.v != nfq.Drop {
			t.Fatalf("segment at %#x: %+v, want a drop", seq, v)
		}
		if v := q.wait(t, 3); v.mark != sniBad {
			t.Fatalf("after the segment at %#x: %+v", seq, v)
		}
	}
}

// A new SYN on the same addresses and ports can come at the same time as
// the verdict of the old flow. The old verdict must not go to the data of
// the new connection. Data that is not a ClientHello never gets the ok
// mark. The race is short. Thus the test runs it many times, and moves the
// SYN by a different delay each time.
func TestSNIDataAfterANewSYNNeverGetsTheOldVerdict(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("the race needs two threads")
	}
	dst := "203.0.113.9"
	hello := clientHello(t, "a.example")
	junk := make([]byte, 64)
	ctx := context.Background()
	var sink int
	for i := range 4000 {
		q := newFakeQueue()
		asked := make(chan struct{})
		var release atomic.Bool
		c := newSNICheck(q, func(context.Context, netip.Addr, string) ([]netip.Addr, bool, error) {
			close(asked)
			for !release.Load() {
			}
			return []netip.Addr{netip.MustParseAddr(dst)}, false, nil
		}, nil)
		c.logf = func(string, ...any) {}
		c.wait = time.Hour
		c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(dst, 1000, tcpSYN, hello)})
		<-asked
		syn := tcp4f(dst, 263144, tcpSYN, nil)
		release.Store(true)
		for j := range i % 400 {
			sink += j
		}
		c.packet(ctx, nfq.Packet{ID: 2, Payload: syn})
		c.judges.Wait()
		c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4(dst, 263145, junk)})
		if v := q.wait(t, 3); v.mark&sniBits == sniOK {
			t.Fatalf("run %d: data that is not a ClientHello after a new SYN: %+v (SYN %+v, old flow %+v)", i, v, q.wait(t, 2), q.wait(t, 1))
		}
	}
	_ = sink
}

// A new SYN on the same addresses and ports starts a new check. The
// verdict of the old connection does not go to the new one. A retransmit
// of the first SYN, with the same data, is part of the same check.
func TestSNINewSYNStartsAFreshCheck(t *testing.T) {
	dst := "203.0.113.9"
	r := &fakeResolve{ans: map[string][]netip.Addr{"a.example": {netip.MustParseAddr(dst)}}}
	hello := clientHello(t, "a.example")
	junk := make([]byte, 64)
	ctx := context.Background()
	bad := func(t *testing.T, q *fakeQueue, id uint32, what string) {
		t.Helper()
		if v := q.wait(t, id); v.mark&sniBits == sniOK {
			t.Fatalf("%s: %+v, want no ok mark", what, v)
		}
	}
	ok := func(t *testing.T, q *fakeQueue, id uint32, what string) {
		t.Helper()
		if v := q.wait(t, id); v.v != nfq.Repeat || v.mark&sniBits != sniOK {
			t.Fatalf("%s: %+v, want the ok mark", what, v)
		}
	}

	t.Run("SYN without data, then data that is not TLS", func(t *testing.T) {
		c, q := newTestCheck(t, r)
		c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(dst, 1000, tcpSYN, hello)})
		ok(t, q, 1, "first connection")
		c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4f(dst, 263144, tcpSYN, nil)})
		if v := q.wait(t, 2); v.v != nfq.Accept || v.set {
			t.Fatalf("new SYN: %+v, want a plain accept", v)
		}
		c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4(dst, 263145, junk)})
		bad(t, q, 3, "data that is not TLS on the new connection")
	})

	t.Run("SYN with Fast Open data that is not TLS", func(t *testing.T) {
		c, q := newTestCheck(t, r)
		c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(dst, 1000, tcpSYN, hello)})
		ok(t, q, 1, "first connection")
		c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4f(dst, 263144, tcpSYN, junk)})
		bad(t, q, 2, "Fast Open SYN with data that is not TLS")
		c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4(dst, 263145+64, junk)})
		bad(t, q, 3, "more data on that connection")
	})

	t.Run("new SYN while the lookup runs", func(t *testing.T) {
		q := newFakeQueue()
		rel := make(chan struct{})
		c := newSNICheck(q, func(context.Context, netip.Addr, string) ([]netip.Addr, bool, error) {
			<-rel
			return []netip.Addr{netip.MustParseAddr(dst)}, false, nil
		}, nil)
		c.logf = t.Logf
		c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(dst, 1000, tcpSYN, hello)})
		c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4f(dst, 263144, tcpSYN, nil)})
		if v := q.wait(t, 2); v.v != nfq.Drop {
			t.Fatalf("SYN that moves the stream: %+v, want a drop", v)
		}
		bad(t, q, 1, "old flow")
		close(rel)
		c.judges.Wait()
		c.packet(ctx, nfq.Packet{ID: 3, Payload: tcp4(dst, 263145, junk)})
		bad(t, q, 3, "data after the dropped SYN")
	})

	t.Run("retransmit of a Fast Open SYN while the lookup runs", func(t *testing.T) {
		q := newFakeQueue()
		rel := make(chan struct{})
		c := newSNICheck(q, func(context.Context, netip.Addr, string) ([]netip.Addr, bool, error) {
			<-rel
			return []netip.Addr{netip.MustParseAddr(dst)}, false, nil
		}, nil)
		c.logf = t.Logf
		c.packet(ctx, nfq.Packet{ID: 1, Payload: tcp4f(dst, 1000, tcpSYN, hello)})
		c.packet(ctx, nfq.Packet{ID: 2, Payload: tcp4f(dst, 1000, tcpSYN, hello)})
		q.none(t, 1)
		q.none(t, 2)
		close(rel)
		ok(t, q, 1, "Fast Open SYN")
		ok(t, q, 2, "its retransmit")
	})
}

// blockQueue is a queue on which nothing arrives until it closes.
type blockQueue struct {
	once   sync.Once
	closed chan struct{}
}

func (q *blockQueue) Recv() (nfq.Packet, error) {
	<-q.closed
	return nfq.Packet{}, nfq.ErrClosed
}
func (q *blockQueue) Verdict(uint32, uint32, *uint32) error { return nil }
func (q *blockQueue) Close() error {
	q.once.Do(func() { close(q.closed) })
	return nil
}

// pf dns binds the SNI queue through netgate. While netgate is down, or
// refuses, the loop tries again, and the rest of the resolver serves. The
// stop of the resolver closes the queue.
func TestSNILoopRetriesUntilNetgateBinds(t *testing.T) {
	srv, err := New(Config{
		NFTTable: "inet fortress",
		NFT:      &fakeNFT{},
		Segments: []Segment{{
			Name: "house", Iface: "lo", IP: netip.MustParseAddr("127.0.0.2"),
			Upstream: "127.0.0.1:53", NFTSet: "resolved_house_v4", SNIQueue: 1,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	q := &blockQueue{closed: make(chan struct{})}
	asked := make(chan uint16, 8)
	srv.sniRetry = 10 * time.Millisecond
	var tries atomic.Int32
	srv.openSNI = func(num uint16) (sniQueue, error) {
		asked <- num
		if tries.Add(1) == 1 {
			return nil, errors.New("dial unixpacket /run/pi-fortress-netgate/dns.sock: connect: no such file or directory")
		}
		return q, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.sniLoop(ctx, srv.segs[0])
	}()
	for i := range 2 {
		select {
		case n := <-asked:
			if n != 1 {
				t.Fatalf("asked for queue %d, want 1", n)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no try %d to bind the queue", i+1)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the loop did not stop with the resolver")
	}
	select {
	case <-q.closed:
	default:
		t.Fatal("the stop did not close the queue")
	}
}

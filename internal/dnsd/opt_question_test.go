package dnsd

import (
	"encoding/binary"
	"strings"
	"testing"
)

func testQuestionMsg(name string, qtype, qclass uint16) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], 0x1234)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], qclass)
	return append(msg, tail[:]...)
}

// sameQuestion folds ASCII case on the QNAME but must compare QTYPE and
// QCLASS verbatim so numeric type codes in 0x41..0x5A do not fold into
// 0x61..0x7A (for example HTTPS type 65 vs TYPE97).
func TestSameQuestionExactQTypeAndQClass(t *testing.T) {
	qHTTPS := testQuestionMsg("example.com", 65, 1)
	q97 := testQuestionMsg("example.com", 97, 1)
	if sameQuestion(qHTTPS, q97) {
		t.Fatal("sameQuestion folded QTYPE 65 (HTTPS) into QTYPE 97")
	}
	qUpper := testQuestionMsg("EXAMPLE.COM", 65, 1)
	if !sameQuestion(qHTTPS, qUpper) {
		t.Fatal("sameQuestion failed to match QNAME differing only in case")
	}
	qOtherClass := testQuestionMsg("example.com", 65, 'A')
	qLowerClass := testQuestionMsg("example.com", 65, 'a')
	if sameQuestion(qOtherClass, qLowerClass) {
		t.Fatal("sameQuestion folded QCLASS")
	}
}

// stripOPT must keep an upstream OPT record whose extended-RCODE byte is
// non-zero (for example BADVERS, RCODE 16) instead of erasing it.
func TestStripOPTKeepsExtendedRcode(t *testing.T) {
	q := testQuestionMsg("example.com", 1, 1)
	resp := append([]byte(nil), q...)
	resp[2] |= 0x80
	binary.BigEndian.PutUint16(resp[10:12], 1)
	opt := []byte{
		0x00,
		0x00, 41,
		0x04, 0xd0,
		0x01, 0x00, 0x00, 0x00, // extended RCODE = 1 (BADVERS)
		0x00, 0x00,
	}
	resp = append(resp, opt...)
	if _, ok := stripOPT(resp); ok {
		t.Fatal("stripOPT stripped an OPT carrying a non-zero extended RCODE")
	}
	// With extended RCODE 0, stripOPT still strips a trailing OPT cleanly.
	resp[len(resp)-6] = 0
	if out, ok := stripOPT(resp); !ok || len(out) != len(q) {
		t.Fatalf("stripOPT failed on zero extended RCODE: ok=%v len=%d", ok, len(out))
	}
}

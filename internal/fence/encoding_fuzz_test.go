package fence

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"strings"
	"testing"
)

func fuzzGzip(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

func fuzzZlib(b []byte) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

// FuzzDecodeRequestBody tests gzip, deflate, and stacked decodes on arbitrary
// input. Decoded size must stay within maxDecodedBody, valid round trips must
// match, and trailing bytes after a deflate stream must always fail decode.
func FuzzDecodeRequestBody(f *testing.F) {
	f.Add(fuzzGzip([]byte(`{"k":"v"}`)), uint8(0), []byte("x"))
	f.Add(fuzzZlib([]byte(`{"k":"v"}`)), uint8(1), []byte("x"))
	f.Add(fuzzZlib(fuzzGzip([]byte("hello"))), uint8(2), []byte("tail"))
	f.Add([]byte("not compressed"), uint8(1), []byte{})
	f.Fuzz(func(t *testing.T, raw []byte, mode uint8, trail []byte) {
		var encs []string
		switch mode % 4 {
		case 0:
			encs = []string{"gzip"}
		case 1:
			encs = []string{"deflate"}
		case 2:
			encs = []string{"gzip", "deflate"}
		case 3:
			encs = []string{"deflate", "gzip"}
		}
		bud := &scanBudget{}
		dec, _, ok := decodeRequestBody(encs, raw, bud)
		if ok && int64(len(dec)) > maxDecodedBody {
			t.Fatalf("decoded length %d exceeds maxDecodedBody %d", len(dec), maxDecodedBody)
		}

		// Valid single-layer round trip and deflate trailing-bytes check.
		if len(raw) <= 64<<10 {
			z := fuzzZlib(raw)
			if got, _, zok := decodeRequestBody([]string{"deflate"}, z, &scanBudget{}); !zok || !bytes.Equal(got, raw) {
				t.Fatalf("deflate round trip failed: ok=%v len=%d want=%d", zok, len(got), len(raw))
			}
			if len(trail) > 0 {
				withTrail := append(bytes.Clone(z), trail...)
				if _, _, zok := decodeRequestBody([]string{"deflate"}, withTrail, &scanBudget{}); zok {
					t.Fatalf("deflate accepted %d trailing bytes", len(trail))
				}
			}
			g := fuzzGzip(raw)
			if got, _, gok := decodeRequestBody([]string{"gzip"}, g, &scanBudget{}); !gok || !bytes.Equal(got, raw) {
				t.Fatalf("gzip round trip failed: ok=%v len=%d want=%d", gok, len(got), len(raw))
			}
		}

		// A zero-byte reserve must stop any non-empty decode cleanly.
		tight := &scanBudget{reserve: func(int64) bool { return false }}
		if d, _, ok := decodeRequestBody(encs, raw, tight); ok && len(d) > 0 {
			t.Fatalf("decode succeeded with %d bytes despite refused budget", len(d))
		}
	})
}

// FuzzJSONEscaped checks budget accounting and escape decoding across
// arbitrary and nested JSON inputs.
func FuzzJSONEscaped(f *testing.F) {
	f.Add([]byte(`{"a":"\u0063anary-live-7f3a9c2e51"}`), uint16(4096))
	f.Add([]byte(`{"a":"{\"b\":\"\\u0063anary-live-7f3a9c2e51\"}"}`), uint16(4096))
	f.Add([]byte(`{"a":"unterminated \"\\`), uint16(64))
	f.Fuzz(func(t *testing.T, body []byte, capBytes uint16) {
		if len(body) > 32<<10 {
			return
		}
		var used int64
		limit := int64(capBytes)
		bud := &scanBudget{reserve: func(n int64) bool {
			if used+n > limit {
				return false
			}
			used += n
			return true
		}}
		out := jsonEscaped(body, jsonRounds, nil, bud)
		if int64(len(out)) > limit {
			t.Fatalf("jsonEscaped produced %d bytes over budget %d", len(out), limit)
		}
	})
}

// FuzzRefreshParsers checks RefreshTokenField, StrictFields, IsOAuthPath,
// and BasicCredentials on arbitrary inputs.
func FuzzRefreshParsers(f *testing.F) {
	f.Add(`{"grant_type":"refresh_token","refresh_token":"tok"}`, "/v1/oauth/token", "Basic dXNlcjpwYXNz")
	f.Add(`{"refresh_token":"a","REFRESH_TOKEN":"b"}`, "/oauth/token#frag", "basic\t eA==")
	f.Add(`{"refresh_token":"\u0073k"}`, "https://platform.claude.com/v1/oauth/token?x=1", "Bearer abc")
	f.Fuzz(func(t *testing.T, body, target, auth string) {
		if len(body) > 16<<10 {
			return
		}
		b := []byte(body)
		if val, ok := RefreshTokenField(b); ok {
			if strings.ContainsRune(val, '\\') {
				t.Fatalf("RefreshTokenField accepted backslash in %q", val)
			}
			sf, sok := StrictFields(b, "refresh_token")
			if !sok || sf["refresh_token"] != val {
				t.Fatalf("RefreshTokenField %q disagrees with StrictFields %v (%v)", val, sf, sok)
			}
		}
		if sf, ok := StrictFields(b, "access_token", "refresh_token"); ok {
			for k, v := range sf {
				if strings.ContainsRune(v, '\\') {
					t.Fatalf("StrictFields[%q] accepted backslash in %q", k, v)
				}
			}
		}
		if IsOAuthPath(target) && strings.Contains(target, "#") {
			t.Fatalf("IsOAuthPath accepted fragment in %q", target)
		}
		_, at, ok := BasicCredentials("Authorization", auth)
		if ok && (at < 0 || at > len(auth)) {
			t.Fatalf("BasicCredentials returned out-of-range offset %d for %q", at, auth)
		}
	})
}

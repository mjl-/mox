package message

import (
	"bytes"
	"mime"
	"strings"
	"testing"
)

func TestComposeSubject(t *testing.T) {
	test := func(smtputf8 bool, subject, expEncoded string) {
		t.Helper()
		var b bytes.Buffer
		xc := NewComposer(&b, 0, smtputf8)
		xc.Subject(subject)
		xc.Flush()
		v, ok := strings.CutPrefix(b.String(), "Subject: ")
		if !ok || !strings.HasSuffix(v, "\r\n") {
			t.Fatalf("bad header %q", b.String())
		}
		v = strings.TrimSuffix(v, "\r\n")
		if expEncoded != "" && v != expEncoded {
			t.Fatalf("subject %q: got encoded %q, expected %q", subject, v, expEncoded)
		}
		for line := range strings.SplitSeq(v, "\r\n") {
			if len(line) > 78 {
				t.Fatalf("subject %q: line too long: %q", subject, line)
			}
		}
		// Unfolding only removes CRLF. ../rfc/5322:475
		dec, err := new(mime.WordDecoder).DecodeHeader(strings.ReplaceAll(v, "\r\n", ""))
		if err != nil {
			t.Fatalf("subject %q: decode: %v", subject, err)
		}
		if dec != subject {
			t.Fatalf("subject %q: decoded to %q", subject, dec)
		}
	}

	test(false, "hello world", "hello world")
	test(false, "héllo world", "=?utf-8?q?h=C3=A9llo?= world")
	// Adjacent non-ascii words must be encoded together, white space between
	// encoded-words is ignored.
	test(false, "über Größe", "=?utf-8?q?=C3=BCber_Gr=C3=B6=C3=9Fe?=")
	test(false, "a über  Größe b", "a =?utf-8?q?=C3=BCber__Gr=C3=B6=C3=9Fe?= b")
	test(false, "über a Größe ", "")
	test(false, strings.Repeat("ünïcödé ", 20), "")
	test(false, strings.Repeat("ascii words ", 20)+"ünïcödé", "")
	// Long subjects are folded without adding white space.
	test(false, strings.Repeat("abcdefghi ", 9)+"end", strings.Repeat("abcdefghi ", 5)+"abcdefghi\r\n abcdefghi abcdefghi abcdefghi end")
	test(true, "über Größe", "über Größe")
}

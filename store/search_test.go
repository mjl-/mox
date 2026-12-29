package store

import (
	"strings"
	"testing"

	"github.com/mjl-/mox/message"
	"github.com/mjl-/mox/mlog"
)

func TestWordSearch(t *testing.T) {
	log := mlog.New("store", nil)

	for _, foldLatin := range []bool{false, true} {
		test := func(msg string, words []string, headerToo, exp bool) {
			t.Helper()
			msg = strings.ReplaceAll(msg, "\n", "\r\n")
			p, err := message.EnsurePart(log.Logger, false, strings.NewReader(msg), int64(len(msg)))
			if err != nil {
				t.Fatalf("parsing message: %v", err)
			}
			ws := PrepareWordSearch(words, nil, foldLatin)
			match, err := ws.MatchPart(log, &p, headerToo)
			if err != nil {
				t.Fatalf("match: %v", err)
			}
			if match != exp {
				t.Fatalf("foldLatin %v, words %q: match %v, expected %v", foldLatin, words, match, exp)
			}
		}

		// Without Content-Type, the body is text/plain.
		test("Subject: test\n\nA Zebra crossing\n", []string{"zebra"}, false, true)
		test("Subject: test\n\nA Zebra crossing\n", []string{"subject"}, false, false)
		test("Subject: test\n\nA Zebra crossing\n", []string{"subject", "zebra"}, true, true)
		test("Content-Type: text/plain\n\nzebra\n", []string{"zebra"}, false, true)
		test("Content-Type: application/octet-stream\n\nzebra\n", []string{"zebra"}, false, false)
		test("Subject: test\n\nPrilis\n", []string{"příliš"}, false, foldLatin)
	}
}

package store

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mjl-/mox/mlog"
)

func TestMboxReader(t *testing.T) {
	createTemp := func(log mlog.Log, pattern string) (*os.File, error) {
		return os.CreateTemp("", pattern)
	}
	mboxf, err := os.Open("../testdata/importtest.mbox")
	if err != nil {
		t.Fatalf("open mbox: %v", err)
	}
	defer mboxf.Close()

	log := mlog.New("mboxreader", nil)
	mr, err := NewMboxReader(log, createTemp, mboxf.Name(), mboxf)
	if err != nil {
		t.Fatalf("new mbox reader: %v", err)
	}
	_, mf0, _, err := mr.Next()
	if err != nil {
		t.Fatalf("next mbox message: %v", err)
	}
	defer os.Remove(mf0.Name())
	defer mf0.Close()

	_, mf1, _, err := mr.Next()
	if err != nil {
		t.Fatalf("next mbox message: %v", err)
	}
	defer os.Remove(mf1.Name())
	defer mf1.Close()

	_, _, _, err = mr.Next()
	if err != io.EOF {
		t.Fatalf("got err %v, expected eof for next mbox message", err)
	}

	// An unterminated final line must keep all its bytes.
	mr2, err := NewMboxReader(log, createTemp, "test.mbox", strings.NewReader("From a@b  Mon Jan  2 15:04:05 2006\nSubject: test\n\nbody-no-newline"))
	if err != nil {
		t.Fatalf("new mbox reader: %v", err)
	}
	_, mf2, _, err := mr2.Next()
	if err != nil {
		t.Fatalf("next mbox message: %v", err)
	}
	defer os.Remove(mf2.Name())
	defer mf2.Close()
	if _, err := mf2.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek: %v", err)
	}
	data, err := io.ReadAll(mf2)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if want := "Subject: test\r\n\r\nbody-no-newline\r\n"; string(data) != want {
		t.Fatalf("unterminated mbox line, got %q, want %q", data, want)
	}
}

func TestMaildirReader(t *testing.T) {
	createTemp := func(log mlog.Log, pattern string) (*os.File, error) {
		return os.CreateTemp("", pattern)
	}

	// todo: rename 1642966915.1.mox to "1642966915.1.mox:2,"? cannot have that name in the git repo because go module (or the proxy) doesn't like it. could also add some flags and test they survive the import.

	names := []string{
		"cur/1642966915.1.mox",
		"cur/1642970123.9.mox",
		"new/1642968136.5.mox",
		"new/1642972987.13.mox",
	}

	log := mlog.New("maildirreader", nil)
	mr, err := NewMaildirReader(log, createTemp, "../testdata/importtest.maildir")
	if err != nil {
		t.Fatalf("new maildir reader: %v", err)
	}
	for _, exp := range names {
		_, mf, fn, err := mr.Next()
		if err != nil {
			t.Fatalf("next maildir message: %v", err)
		}
		defer os.Remove(mf.Name())
		defer mf.Close()

		if !strings.HasSuffix(fn, exp) {
			t.Fatalf("next maildir message, got %q, expected path ending in %q", fn, exp)
		}
	}

	_, _, _, err = mr.Next()
	if err != io.EOF {
		t.Fatalf("got err %v, expected eof for next maildir message", err)
	}

	// An unterminated final line must keep all its bytes.
	dir := t.TempDir()
	for _, sub := range []string{"cur", "new"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", sub, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "new", "1642966915.1.mox"), []byte("Subject: test\n\nbody-no-newline"), 0644); err != nil {
		t.Fatalf("write maildir: %v", err)
	}
	mr2, err := NewMaildirReader(log, createTemp, dir)
	if err != nil {
		t.Fatalf("new maildir reader: %v", err)
	}
	defer mr2.Close()
	_, mf2, _, err := mr2.Next()
	if err != nil {
		t.Fatalf("next maildir message: %v", err)
	}
	defer os.Remove(mf2.Name())
	defer mf2.Close()
	if _, err := mf2.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek: %v", err)
	}
	data, err := io.ReadAll(mf2)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if want := "Subject: test\r\n\r\nbody-no-newline\r\n"; string(data) != want {
		t.Fatalf("unterminated maildir line, got %q, want %q", data, want)
	}
}

func TestParseDovecotKeywords(t *testing.T) {
	const data = `0 Old
1 Junk
2 NonJunk
3 $Forwarded
4 $Junk
`
	flags, err := ParseDovecotKeywordsFlags(strings.NewReader(data), mlog.New("dovecotkeywords", nil))
	if err != nil {
		t.Fatalf("parsing dovecot-keywords: %v", err)
	}
	got := strings.Join(flags, ",")
	want := "old,junk,nonjunk,$forwarded,$junk"
	if got != want {
		t.Fatalf("parsing dovecot keywords, got %q, expect %q", got, want)

	}
}

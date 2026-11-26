package source

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const org = "01a21950-1316-725b-8c44-feca8da3d291"
const other = "01a21950-1316-725b-8c44-feca8da3d292"

func hashOf(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func TestUploadOnlyWhatsMissingThenMaterialize(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	a, b := hashOf("hello\n"), hashOf("#!/bin/sh\necho hi\n")

	missing, err := s.Missing(org, []string{a, b, a})
	if err != nil || len(missing) != 2 {
		t.Fatalf("missing %v %v", missing, err)
	}
	if err := s.PutBlob(org, a, strings.NewReader("not hello")); err == nil {
		t.Fatal("a blob that doesn't match its hash was accepted")
	}
	s.PutBlob(org, a, strings.NewReader("hello\n"))
	s.PutBlob(org, b, strings.NewReader("#!/bin/sh\necho hi\n"))
	if missing, _ := s.Missing(org, []string{a, b}); len(missing) != 0 {
		t.Fatalf("still missing %v", missing)
	}
	if missing, _ := s.Missing(other, []string{a}); len(missing) != 1 {
		t.Fatal("another organization saw this organization's blob")
	}

	tree, err := s.PutTree(org, []Entry{{Path: "src/a.txt", Mode: 0o644, Hash: a}, {Path: "bin/run", Mode: 0o755, Hash: b}})
	if err != nil {
		t.Fatal(err)
	}
	again, _ := s.PutTree(org, []Entry{{Path: "bin/run", Mode: 0o755, Hash: b}, {Path: "src/a.txt", Mode: 0o644, Hash: a}})
	if tree != again {
		t.Fatal("the same files in another order named a different tree")
	}

	dir := t.TempDir()
	if err := s.Materialize(org, tree, dir); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "src/a.txt"))
	st, _ := os.Stat(filepath.Join(dir, "bin/run"))
	if string(got) != "hello\n" || st.Mode()&0o111 == 0 {
		t.Fatalf("materialized %q mode %v", got, st.Mode())
	}
	if st, _ := os.Stat(filepath.Join(dir, "src/a.txt")); st.Mode().Perm() != 0o644 {
		t.Fatalf("a plain file is %v; builds need it readable", st.Mode().Perm())
	}
	if err := s.Materialize(other, tree, t.TempDir()); err == nil {
		t.Fatal("another organization materialized this organization's tree")
	}
}

func TestTreesRejectPathsThatEscape(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	a := hashOf("x")
	s.PutBlob(org, a, strings.NewReader("x"))
	for _, p := range []string{"../etc/passwd", "/etc/passwd", "a/../../b", "a//b", ""} {
		if _, err := s.PutTree(org, []Entry{{Path: p, Mode: 0o644, Hash: a}}); err == nil {
			t.Errorf("accepted %q", p)
		}
	}
	if _, err := s.PutTree(org, []Entry{{Path: "a", Mode: 0o644, Hash: hashOf("never uploaded")}}); err == nil {
		t.Error("accepted a tree with a blob that was never uploaded")
	}
}

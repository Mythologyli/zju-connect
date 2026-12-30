package privatefile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceSessionCache(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.json")
	for _, data := range []string{"first", "next"} {
		if err := Replace(path, []byte(data)); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != data {
			t.Fatalf("saved data %q: %v", got, err)
		}
	}
	bad := filepath.Join(dir, "occupied")
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	if err := Replace(bad, []byte("bad")); err == nil {
		t.Fatal("replaced directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("temporary file survived: %v %v", entries, err)
	}
}

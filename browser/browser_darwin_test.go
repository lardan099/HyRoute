//go:build darwin

package browser

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestRepairExtensionPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), DirName)
	if err := os.MkdirAll(filepath.Join(dir, "icons"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(dir); err != nil {
		t.Fatal(err)
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		want := fs.FileMode(0o644)
		if d.IsDir() {
			want = 0o755
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s: mode %o, want %o", path, got, want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestExtensionRejectsLinkedDirectory(t *testing.T) {
	other := t.TempDir()
	dir := filepath.Join(t.TempDir(), DirName)
	if err := os.Symlink(other, dir); err != nil {
		t.Fatal(err)
	}
	if err := Write(dir); err == nil {
		t.Fatal("accepted a symlink as the shared extension directory")
	}
	if files, err := os.ReadDir(other); err != nil || len(files) != 0 {
		t.Fatalf("unexpected writes through link: %v %v", files, err)
	}
}

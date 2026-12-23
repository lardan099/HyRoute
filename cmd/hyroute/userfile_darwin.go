//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/lardan099/hyroute/internal/store"
)

// fileUser is the account of the window that picked a file in its dialog
// (LOCAL_PEERCRED of its connection). The service runs as root and the
// path is the window's answer: the file is written with that account's
// rights, by a shell of its own, never by root (only a root window gets
// root's). Backup reads now stay inside the window that got file access.
type fileUser struct {
	ok     bool
	uid    uint32
	groups []uint32 // the first is the primary group
}

var errDialogGone = errors.New("окно, в котором выбран файл, закрылось: повторите")

// command runs name as u: Go's child drops to u's groups and uid before
// it executes name.
func (u fileUser) command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cred := &syscall.Credential{Uid: u.uid, Gid: u.groups[0], Groups: u.groups[1:]}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	return cmd
}

// writeScript writes stdin beside $1 and renames it over $1: a link in
// the file's place is replaced, not followed.
const writeScript = `umask 077 && t="$1.hyroute-$$" && cat > "$t" && mv -f -- "$t" "$1" || { rm -f -- "$t"; exit 1; }`

func (u fileUser) check(path string) (string, error) {
	if !u.ok || len(u.groups) == 0 {
		return "", errDialogGone
	}
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("«%s»: нужен полный путь", path)
	}
	return path, nil
}

// writeUserFile writes b to path, a file u picked.
func (g *GUI) writeUserFile(u fileUser, path string, b []byte) error {
	path, err := u.check(path)
	if err != nil {
		return err
	}
	if u.uid == 0 {
		return store.WriteUserFile(path, b)
	}
	cmd := u.command("/bin/sh", "-c", writeScript, "sh", path)
	cmd.Stdin = bytes.NewReader(b)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("файл «%s» не записан: %s", path, firstLine(out, err))
	}
	return nil
}

// openBackupFile replaces the service's readUserFile and readScript (which
// printed $1 when it was a regular file, with the read bounded to max bytes).
// A child of the daemon lacks the window's macOS permission for Downloads,
// even with the same uid. Keep all parts on the peer that showed the dialog.
func (g *GUI) openBackupFile(o runtime.OpenDialogOptions) (string, []byte, error) {
	p := g.win.current()
	if p == nil {
		return "", nil, errNoWindow
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	return receiveBackup(ctx, p, o)
}

func firstLine(out []byte, err error) string {
	s := strings.TrimSpace(string(out))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return err.Error()
	}
	return s
}

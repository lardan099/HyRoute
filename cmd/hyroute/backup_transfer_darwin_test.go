//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/lardan099/hyroute/internal/app"
	"github.com/lardan099/hyroute/internal/backup"
	"github.com/lardan099/hyroute/internal/rules"
	"github.com/lardan099/hyroute/internal/session"
	"github.com/lardan099/hyroute/internal/store"
	"github.com/lardan099/hyroute/internal/uirpc"
)

func runBackupDialog(t *testing.T, answer uirpc.Handler) (string, []byte, error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	service, window := uirpc.New(a, a), uirpc.New(b, b)
	window.OnCall = answer
	go service.Run()
	go window.Run()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	return receiveBackup(ctx, service, runtime.OpenDialogOptions{Title: "Выберите копию"})
}

func TestBackupWindowReadsSelection(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Downloads")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "Мои правила.hyroute-backup")
	for _, size := range []int{0, 123, backupChunk, 2*backupChunk + 13} {
		want := bytes.Repeat([]byte{0, 1, 0xff}, size/3+1)[:size]
		if err := os.WriteFile(path, want, 0o600); err != nil {
			t.Fatal(err)
		}
		var transfer backupTransfer
		open := func(_ context.Context, o runtime.OpenDialogOptions) (string, error) {
			if o.Title != "Выберите копию" {
				return "", errors.New("wrong dialog")
			}
			return path, nil
		}
		name, data, err := runBackupDialog(t, func(m string, a []json.RawMessage) (any, error) {
			reply, err := transfer.answer(t.Context(), m, a, open)
			if err == nil && m == "dialog.openBackup" {
				// The service must not reopen the file, even for later chunks.
				err = os.Remove(path)
			}
			return reply, err
		})
		if err != nil || name != filepath.Base(path) || !bytes.Equal(data, want) {
			t.Fatalf("size %d: name %q, got %d bytes, err %v", size, name, len(data), err)
		}
		if _, err := transfer.next(transfer.id); err == nil {
			t.Fatal("data left after transfer")
		}
	}
}

func TestBackupWindowCancelAndErrors(t *testing.T) {
	var transfer backupTransfer
	name, data, err := runBackupDialog(t, func(m string, a []json.RawMessage) (any, error) {
		return transfer.answer(t.Context(), m, a, func(context.Context, runtime.OpenDialogOptions) (string, error) {
			return "", nil
		})
	})
	if err != nil || name != "" || data != nil {
		t.Fatalf("cancel: %q, %v, %v", name, data, err)
	}
	if _, err := transfer.pick(t.TempDir(), nil); err == nil {
		t.Fatal("accepted directory")
	}
	f, err := os.CreateTemp(t.TempDir(), "large")
	if err != nil {
		t.Fatal(err)
	}
	err = f.Truncate(backup.MaxFile + 1)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transfer.pick(f.Name(), nil); !errors.Is(err, backup.ErrTooLarge) {
		t.Fatalf("oversized file: %v", err)
	}
}

func TestRestoreRulesFromDownloads(t *testing.T) {
	newController := func() *app.Controller {
		st, err := store.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		c := app.New(st, nil, session.Config{}, nil)
		if err := c.Load(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	src, dst := newController(), newController()
	settings := src.Settings()
	settings.DefaultAction = rules.Direct
	settings.Rules = []rules.Rule{{Name: "Пример", Apps: []rules.AppMatch{{Pattern: "curl.exe"}}, Action: rules.Block}}
	if _, err := src.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	b, err := src.ExportBackup(app.BackupExportOptions{Sections: []string{"rules"}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "Downloads", "Правила.hyroute-backup")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var transfer backupTransfer
	name, data, err := runBackupDialog(t, func(m string, a []json.RawMessage) (any, error) {
		return transfer.answer(t.Context(), m, a, func(context.Context, runtime.OpenDialogOptions) (string, error) {
			return path, nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	opened, err := dst.OpenBackup(name, data)
	if err != nil {
		t.Fatal(err)
	}
	ch := app.BackupChoice{Sections: map[string]string{"rules": "replace"}}
	plan, err := dst.PlanBackup(opened.Token, ch)
	if err != nil || plan.Error != "" {
		t.Fatalf("plan: %v %s", err, plan.Error)
	}
	if _, err := dst.ApplyBackup(opened.Token, ch, app.BackupAppearance{}, plan.Digest); err != nil {
		t.Fatal(err)
	}
	if got := dst.Settings().Rules; len(got) != 1 || got[0].Name != "Пример" || got[0].Action != rules.Block {
		t.Fatalf("restored rules: %+v", got)
	}
}

func TestBackupRejectsIncompleteTransfer(t *testing.T) {
	for _, size := range []int{-1, 10, backup.MaxFile + 1, backupChunk + 1} {
		_, data, err := runBackupDialog(t, func(m string, a []json.RawMessage) (any, error) {
			if m == "dialog.backupNext" {
				return []byte{}, nil
			}
			s := backupSelection{Name: "rules.hyroute", Size: size, ID: 1}
			if size == backupChunk+1 {
				s.Data = make([]byte, backupChunk)
			}
			return s, nil
		})
		if err == nil || data != nil {
			t.Fatalf("accepted partial data for %d bytes", size)
		}
	}
}

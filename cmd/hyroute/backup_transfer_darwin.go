//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/lardan099/hyroute/internal/backup"
	"github.com/lardan099/hyroute/internal/store"
	"github.com/lardan099/hyroute/internal/uirpc"
)

// A backup can exceed uirpc.MaxFrame even before JSON encodes bytes as
// base64. Most files fit in the first reply. No temporary copy on disk.
const backupChunk = 4 << 20

type backupSelection struct {
	Name string
	Size int
	ID   uint64
	Data []byte
}

// Each window keeps at most one unfinished transfer. The ID prevents an
// overlapping selection from supplying bytes to a previous request.
type backupTransfer struct {
	mu   sync.Mutex
	id   uint64
	rest []byte
}

func (t *backupTransfer) answer(ctx context.Context, method string, args []json.RawMessage,
	open func(context.Context, runtime.OpenDialogOptions) (string, error)) (any, error) {
	if len(args) != 1 {
		return nil, errors.New("неверный запрос резервной копии")
	}
	if method == "dialog.backupNext" {
		var id uint64
		if err := json.Unmarshal(args[0], &id); err != nil {
			return nil, err
		}
		return t.next(id)
	}
	var o runtime.OpenDialogOptions
	if err := json.Unmarshal(args[0], &o); err != nil {
		return nil, err
	}
	return t.pick(open(ctx, o))
}

// pick runs in HyRoute.app. Only the native dialog supplies a path.
func (t *backupTransfer) pick(path string, err error) (backupSelection, error) {
	if err != nil || path == "" {
		return backupSelection{}, err
	}
	// Reject named pipes before opening them. ReadUserFile checks the
	// opened file again and enforces the limit even if the file grows.
	fi, err := os.Stat(path)
	if err != nil {
		return backupSelection{}, err
	}
	if !fi.Mode().IsRegular() {
		return backupSelection{}, fmt.Errorf("«%s» — не обычный файл", path)
	}
	b, err := store.ReadUserFile(path, backup.MaxFile)
	if errors.Is(err, store.ErrUserFileTooLarge) {
		return backupSelection{}, backup.ErrTooLarge
	}
	if err != nil {
		return backupSelection{}, fmt.Errorf("файл «%s» не прочитан: %w", path, err)
	}
	n := min(len(b), backupChunk)
	s := backupSelection{Name: filepath.Base(path), Size: len(b), Data: b[:n]}
	if n < len(b) {
		t.mu.Lock()
		t.id++
		s.ID, t.rest = t.id, b[n:]
		t.mu.Unlock()
		// Release the remainder even if the caller goes away mid-transfer.
		id := s.ID
		time.AfterFunc(time.Minute, func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.id == id {
				t.rest = nil
			}
		})
	}
	return s, nil
}

func (t *backupTransfer) next(id uint64) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if id != t.id || len(t.rest) == 0 {
		return nil, errors.New("передача прервана, выберите резервную копию ещё раз")
	}
	n := min(len(t.rest), backupChunk)
	b := t.rest[:n]
	t.rest = t.rest[n:]
	if len(t.rest) == 0 {
		t.rest = nil
	}
	return b, nil
}

func receiveBackup(ctx context.Context, p *uirpc.Peer, o runtime.OpenDialogOptions) (string, []byte, error) {
	r, err := p.Call(ctx, "dialog.openBackup", o)
	if err != nil {
		return "", nil, err
	}
	var s backupSelection
	if err := json.Unmarshal(r, &s); err != nil || s.Name == "" {
		return "", nil, err
	}
	if s.Size > backup.MaxFile {
		return "", nil, backup.ErrTooLarge
	}
	invalid := errors.New("неверный размер данных резервной копии")
	if len(s.Data) != min(s.Size, backupChunk) {
		return "", nil, invalid
	}
	if len(s.Data) == s.Size {
		return s.Name, s.Data, nil
	}
	b := make([]byte, s.Size)
	for off := copy(b, s.Data); off < len(b); {
		r, err := p.Call(ctx, "dialog.backupNext", s.ID)
		if err != nil {
			return "", nil, err
		}
		var part []byte
		if err := json.Unmarshal(r, &part); err != nil {
			return "", nil, err
		}
		if len(part) != min(len(b)-off, backupChunk) {
			return "", nil, invalid
		}
		off += copy(b[off:], part)
	}
	return s.Name, b, nil
}

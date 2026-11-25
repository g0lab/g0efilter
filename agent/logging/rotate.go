package logging

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

const (
	rotateMaxBytes   = 100 << 20
	rotateMaxBackups = 3
)

// rotatingFile appends to path; a write that would pass maxBytes first shifts it to
// path.1 (up to path.<maxBackups>). Devices such as /dev/stdout never rotate.
type rotatingFile struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int

	file    *os.File
	size    int64
	regular bool
}

func newRotatingFile(path string) *rotatingFile {
	return &rotatingFile{path: path, maxBytes: rotateMaxBytes, maxBackups: rotateMaxBackups}
}

func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.file == nil {
		err := r.open()
		if err != nil {
			return 0, err
		}
	}

	if r.regular && r.size > 0 && r.size+int64(len(p)) > r.maxBytes {
		err := r.rotate()
		if err != nil {
			return 0, err
		}
	}

	n, err := r.file.Write(p)
	r.size += int64(n)

	if err != nil {
		return n, fmt.Errorf("write %s: %w", r.path, err)
	}

	return n, nil
}

func (r *rotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.file == nil {
		return nil
	}

	err := r.file.Close()
	r.file = nil

	if err != nil {
		return fmt.Errorf("close %s: %w", r.path, err)
	}

	return nil
}

func (r *rotatingFile) open() error {
	err := os.MkdirAll(filepath.Dir(r.path), 0o750)
	if err != nil {
		return fmt.Errorf("create log directory: %w", err)
	}

	// Logs record traffic metadata, so they are private to the agent's user.
	file, err := os.OpenFile(r.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", r.path, err)
	}

	info, err := file.Stat()
	if err != nil {
		_ = file.Close()

		return fmt.Errorf("stat %s: %w", r.path, err)
	}

	r.file, r.size, r.regular = file, info.Size(), info.Mode().IsRegular()

	return nil
}

func (r *rotatingFile) rotate() error {
	err := r.file.Close()
	r.file = nil

	if err != nil {
		return fmt.Errorf("close %s for rotation: %w", r.path, err)
	}

	// Rename replaces an existing target, so the oldest backup falls off the end.
	for i := r.maxBackups - 1; i >= 1; i-- {
		err = os.Rename(r.backup(i), r.backup(i+1))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("rotate %s: %w", r.path, err)
		}
	}

	err = os.Rename(r.path, r.backup(1))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("rotate %s: %w", r.path, err)
	}

	return r.open()
}

func (r *rotatingFile) backup(n int) string {
	return r.path + "." + strconv.Itoa(n)
}

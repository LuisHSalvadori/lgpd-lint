package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxCLIFileBytes = 50 * 1024 * 1024 // 50 MB safety cap for mask/seal/unseal

// readRegularFile reads a regular file after verifying via Lstat that it is not a symlink,
// directory, FIFO, socket, or oversized file.
func readRegularFile(path string, maxBytes int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("recusado: %q é um symlink", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("recusado: %q não é um arquivo regular", path)
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("recusado: %q excede o limite de %d bytes", path, maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxBytes > 0 {
		return io.ReadAll(io.LimitReader(f, maxBytes+1))
	}
	return io.ReadAll(f)
}

// atomicWriteFile writes data to a temporary file in the destination directory
// with restrictive permissions, syncs it, and atomically renames it into place.
// Refuses to overwrite symlinks.
func atomicWriteFile(dest string, data []byte, perm os.FileMode) error {
	if fi, err := os.Lstat(dest); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("recusado: destino %q é um symlink", dest)
		}
	}

	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".lgpd-lint-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, perm)

	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

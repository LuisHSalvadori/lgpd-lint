package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxCLIFileBytes = 50 * 1024 * 1024 // 50 MB safety cap for mask/seal/unseal

// readRegularFile reads a regular file after verifying via Lstat and post-open f.Stat()
// that it is not a symlink, directory, FIFO, socket, or oversized file (no TOCTOU truncation).
func readRegularFile(path string, maxBytes int64) ([]byte, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("recusado: %q é um symlink", path)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("recusado: %q não é um arquivo regular", path)
	}
	if maxBytes > 0 && lfi.Size() > maxBytes {
		return nil, fmt.Errorf("recusado: %q excede o limite de %d bytes", path, maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return nil, fmt.Errorf("recusado: %q foi alterado ou não é um arquivo regular", path)
	}
	if maxBytes > 0 && ffi.Size() > maxBytes {
		return nil, fmt.Errorf("recusado: %q excede o limite de %d bytes", path, maxBytes)
	}
	if maxBytes > 0 {
		data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("recusado: %q excede o limite de %d bytes", path, maxBytes)
		}
		return data, nil
	}
	return io.ReadAll(f)
}

// atomicWriteFile writes data to a temporary file in the destination directory
// with restrictive permissions, syncs it, and atomically renames it into place.
// Refuses to overwrite symlinks or directories.
func atomicWriteFile(dest string, data []byte, perm os.FileMode) error {
	if fi, err := os.Lstat(dest); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("recusado: destino %q é um symlink", dest)
		}
		if fi.IsDir() {
			return fmt.Errorf("recusado: destino %q é um diretório", dest)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	dir := filepath.Dir(dest)
	dirPerm := os.FileMode(0o700)
	if perm&0o044 != 0 {
		dirPerm = 0o755
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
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

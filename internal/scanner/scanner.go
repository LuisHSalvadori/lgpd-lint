package scanner

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
)

const maxFileSizeBytes = 10 * 1024 * 1024 // 10 MB

// DefaultIgnoredDirs are directories skipped automatically during scanning.
var DefaultIgnoredDirs = map[string]bool{
	".git":         true,
	".hg":          true,
	".svn":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	"target":       true,
	".next":        true,
	".nuxt":        true,
	"__pycache__":  true,
	".venv":        true,
	"venv":         true,
	".idea":        true,
	".vscode":      true,
}

// DefaultIgnoredExts are common binary/media extensions skipped automatically.
var DefaultIgnoredExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true,
	".pdf": true, ".zip": true, ".tar": true, ".gz": true, ".7z": true, ".rar": true,
	".exe": true, ".dll": true, ".so": true, ".dylib": true, ".bin": true,
	".mp3": true, ".mp4": true, ".mov": true, ".avi": true, ".woff": true, ".woff2": true, ".ttf": true,
}

// Result holds the aggregate outcome of scanning a path.
type Result struct {
	FilesScanned int                `json:"files_scanned"`
	Findings     []detector.Finding `json:"findings"`
}

// ScanPath scans a single regular file or recursively scans a directory.
// Symlinks, FIFOs, sockets, and device files are skipped to prevent root-escape and blocking DoS.
// If a .lgpdignore file exists in the root directory, its rules (including ** and !negation) are respected.
func ScanPath(root string, opts detector.Options) (Result, error) {
	res := Result{
		Findings: []detector.Finding{},
	}

	info, err := os.Lstat(root)
	if err != nil {
		return res, err
	}

	// Reject symlinks and special files on single-path invocation
	if info.Mode()&os.ModeSymlink != 0 {
		return res, errors.New("recusado: caminhos simbólicos (symlinks) não são seguidos por segurança")
	}

	if !info.IsDir() {
		if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxFileSizeBytes {
			return res, nil
		}
		display := normalizeDisplayPath(root)
		findings, scanned, err := scanFile(root, display, opts)
		if err != nil {
			return res, err
		}
		if scanned {
			res.FilesScanned = 1
		}
		res.Findings = append(res.Findings, findings...)
		return res, nil
	}

	matcher := LoadIgnoreFile(filepath.Join(root, ".lgpdignore"))
	canSkipIgnoredDirs := !matcher.HasNegation()
	cleanRoot := filepath.Clean(root)
	preservePrefix := cleanRoot != "." && !filepath.IsAbs(cleanRoot)

	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil // Skip unreadable entries gracefully
		}

		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = p
		}
		rel = filepath.ToSlash(rel)

		if d.IsDir() {
			if p != root {
				if DefaultIgnoredDirs[d.Name()] {
					return filepath.SkipDir
				}
				if canSkipIgnoredDirs && matcher.Match(rel, true) {
					return filepath.SkipDir
				}
			}
			return nil
		}

		// Skip symlinks, FIFOs, sockets, and device files
		if !d.Type().IsRegular() {
			return nil
		}

		if matcher.Match(rel, false) {
			return nil
		}

		ext := strings.ToLower(filepath.Ext(d.Name()))
		if DefaultIgnoredExts[ext] {
			return nil
		}

		fi, err := d.Info()
		if err != nil || fi.Size() == 0 || fi.Size() > maxFileSizeBytes {
			return nil
		}

		display := rel
		if preservePrefix {
			display = filepath.ToSlash(filepath.Join(cleanRoot, filepath.FromSlash(rel)))
		}

		findings, scanned, err := scanFile(p, display, opts)
		if scanned {
			res.FilesScanned++
		}
		// Keep any findings already collected even if a later line exceeded buffer limits
		if len(findings) > 0 {
			res.Findings = append(res.Findings, findings...)
		}
		if err != nil && !errors.Is(err, bufio.ErrTooLong) {
			return nil
		}
		return nil
	})

	return res, err
}

func normalizeDisplayPath(p string) string {
	s := filepath.ToSlash(filepath.Clean(p))
	return strings.TrimPrefix(s, "./")
}

func scanFile(absPath, displayPath string, opts detector.Options) ([]detector.Finding, bool, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	// Re-verify opened handle is a regular file within size limits (TOCTOU guard)
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 || fi.Size() > maxFileSizeBytes {
		return nil, false, nil
	}

	// Check first 512 bytes for null bytes to skip binary files
	header := make([]byte, 512)
	n, err := f.Read(header)
	if err != nil && err != io.EOF {
		return nil, false, err
	}
	if bytes.IndexByte(header[:n], 0) != -1 {
		return nil, false, nil
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, false, err
	}

	var findings []detector.Finding
	var logTracker detector.LogTracker
	sc := bufio.NewScanner(f)
	// Allow long lines (e.g. minified JSON or SQL dumps up to 2MB)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)

	lineNum := 0
	for sc.Scan() {
		lineNum++
		lineFindings := detector.ScanLineWithTracker(displayPath, lineNum, sc.Text(), opts, &logTracker)
		findings = append(findings, lineFindings...)
	}

	return findings, true, sc.Err()
}

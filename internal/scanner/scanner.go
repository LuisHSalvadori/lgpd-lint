package scanner

import (
	"bufio"
	"bytes"
	"io"
	"io/fs"
	"os"
	"path"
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

// ScanPath scans a single file or recursively scans a directory.
// If a .lgpdignore file exists in the root directory, its glob patterns are respected.
func ScanPath(root string, opts detector.Options) (Result, error) {
	var res Result

	info, err := os.Stat(root)
	if err != nil {
		return res, err
	}

	if !info.IsDir() {
		findings, scanned, err := scanFile(root, root, opts)
		if err != nil {
			return res, err
		}
		if scanned {
			res.FilesScanned = 1
		}
		res.Findings = findings
		return res, nil
	}

	ignorePatterns := loadIgnorePatterns(filepath.Join(root, ".lgpdignore"))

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
			if p != root && (DefaultIgnoredDirs[d.Name()] || isIgnored(rel, d.Name(), true, ignorePatterns)) {
				return filepath.SkipDir
			}
			return nil
		}

		if isIgnored(rel, d.Name(), false, ignorePatterns) {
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

		findings, scanned, err := scanFile(p, rel, opts)
		if err != nil {
			return nil
		}
		if scanned {
			res.FilesScanned++
		}
		res.Findings = append(res.Findings, findings...)
		return nil
	})

	return res, err
}

func loadIgnorePatterns(ignorePath string) []string {
	f, err := os.Open(ignorePath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var patterns []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, filepath.ToSlash(line))
	}
	return patterns
}

func isIgnored(relPath, baseName string, isDir bool, patterns []string) bool {
	for _, pat := range patterns {
		dirOnly := strings.HasSuffix(pat, "/")
		clean := strings.TrimSuffix(pat, "/")
		if dirOnly && !isDir {
			continue
		}
		// Match against full relative path or basename
		if ok, _ := path.Match(clean, relPath); ok {
			return true
		}
		if ok, _ := path.Match(clean, baseName); ok {
			return true
		}
		if isDir && (relPath == clean || baseName == clean) {
			return true
		}
	}
	return false
}

func scanFile(absPath, displayPath string, opts detector.Options) ([]detector.Finding, bool, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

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
	sc := bufio.NewScanner(f)
	// Allow long lines (e.g. minified JSON or SQL dumps up to 2MB)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)

	lineNum := 0
	for sc.Scan() {
		lineNum++
		lineFindings := detector.ScanLine(displayPath, lineNum, sc.Text(), opts)
		findings = append(findings, lineFindings...)
	}

	return findings, true, sc.Err()
}

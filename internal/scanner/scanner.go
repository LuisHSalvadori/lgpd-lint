package scanner

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
)

const maxFileSizeBytes = 10 * 1024 * 1024 // 10 MB

// DefaultIgnoredDirs are directories skipped automatically during scanning.
var DefaultIgnoredDirs = map[string]bool{
	".git":          true,
	".hg":           true,
	".svn":          true,
	"node_modules":  true,
	"vendor":        true,
	"dist":          true,
	"build":         true,
	"out":           true,
	"target":        true,
	".next":         true,
	".nuxt":         true,
	".output":       true,
	".vercel":       true,
	".wrangler":     true,
	".svelte-kit":   true,
	".astro":        true,
	".turbo":        true,
	".cache":        true,
	".parcel-cache": true,
	"coverage":      true,
	"__pycache__":   true,
	".pytest_cache": true,
	".mypy_cache":   true,
	".ruff_cache":   true,
	".venv":         true,
	"venv":          true,
	".idea":         true,
	".vscode":       true,
}

const (
	// minifiedLineMaxBytes skips individual mega-lines in JS/CSS bundles
	// (e.g. Webpack/Next.js/Vite chunks) without skipping lines 2..N of normal files.
	minifiedLineMaxBytes = 16384
)

// isMinifiableWebExt returns true for JS/CSS bundle extensions where individual >16 KB lines
// indicate generated/minified bundles (never applies to .json/.csv/.sql/.env/.html/.svg).
func isMinifiableWebExt(ext string) bool {
	switch ext {
	case ".js", ".mjs", ".cjs", ".css":
		return true
	default:
		return false
	}
}

// DefaultIgnoredFiles are dependency lockfiles (lowercase) skipped to avoid hash/noise false positives.
var DefaultIgnoredFiles = map[string]bool{
	"package-lock.json": true,
	"pnpm-lock.yaml":    true,
	"yarn.lock":         true,
	"go.sum":            true,
	"cargo.lock":        true,
	"poetry.lock":       true,
	"composer.lock":     true,
	"gemfile.lock":      true,
}

// DefaultIgnoredExts are common binary/media extensions skipped automatically.
var DefaultIgnoredExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true,
	".pdf": true, ".zip": true, ".tar": true, ".gz": true, ".7z": true, ".rar": true,
	".exe": true, ".dll": true, ".so": true, ".dylib": true, ".bin": true,
	".mp3": true, ".mp4": true, ".mov": true, ".avi": true, ".woff": true, ".woff2": true, ".ttf": true,
	".map": true,
}

// SensitiveCertificateExts are binary digital certificate extensions (e.g. ICP-Brasil A1)
// flagged at file-walk level before binary skipping.
var SensitiveCertificateExts = map[string]bool{
	".pfx": true,
	".p12": true,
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

	if info.Mode()&os.ModeSymlink != 0 {
		return res, errors.New("recusado: caminhos simbólicos (symlinks) não são seguidos por segurança")
	}

	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return res, nil
		}
		display := normalizeDisplayPath(root)
		// When invoked with explicit file paths inside the current workspace (e.g. pre-commit),
		// respect .lgpdignore, default ignored dirs/lockfiles/minified bundles, and binary extensions.
		matcher := &IgnoreMatcher{}
		relForIgnore := display
		if cwd, cwdErr := os.Getwd(); cwdErr == nil {
			if absRoot, absErr := filepath.Abs(root); absErr == nil {
				if rel, relErr := filepath.Rel(cwd, absRoot); relErr == nil {
					slashRel := filepath.ToSlash(rel)
					if slashRel != ".." && !strings.HasPrefix(slashRel, "../") {
						matcher = LoadIgnoreFile(filepath.Join(cwd, ".lgpdignore"))
						relForIgnore = slashRel
					}
				}
			}
		}
		if hasIgnoredDirSegment(relForIgnore) {
			return res, nil
		}
		scanCandidateFile(root, display, relForIgnore, info, matcher, opts, &res)
		return res, nil
	}

	matcher := LoadIgnoreFile(filepath.Join(root, ".lgpdignore"))
	canSkipIgnoredDirs := !matcher.HasNegation()
	cleanRoot := filepath.Clean(root)
	preservePrefix := cleanRoot != "." && !filepath.IsAbs(cleanRoot)

	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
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

		if !d.Type().IsRegular() {
			return nil
		}

		fi, err := d.Info()
		if err != nil {
			return nil
		}

		display := rel
		if preservePrefix {
			display = filepath.ToSlash(filepath.Join(cleanRoot, filepath.FromSlash(rel)))
		}
		scanCandidateFile(p, display, rel, fi, matcher, opts, &res)
		return nil
	})

	return res, err
}

// ScanFiles scans a specific list of relative paths under root (used by --staged and --diff),
// applying the same ignore rules, lockfile filters, symlink checks, and cert detection as ScanPath.
func ScanFiles(root string, relPaths []string, opts detector.Options) (Result, error) {
	res := Result{
		Findings: []detector.Finding{},
	}
	if len(relPaths) == 0 {
		return res, nil
	}
	if rootInfo, err := os.Lstat(root); err != nil {
		return res, err
	} else if rootInfo.Mode()&os.ModeSymlink != 0 {
		return res, errors.New("recusado: caminhos simbólicos (symlinks) não são seguidos por segurança")
	}

	matcher := LoadIgnoreFile(filepath.Join(root, ".lgpdignore"))

	// Deduplicate and sort for deterministic output
	seen := make(map[string]bool, len(relPaths))
	cleanPaths := make([]string, 0, len(relPaths))
	for _, rp := range relPaths {
		norm := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(rp)), "./")
		if norm == "" || norm == "." || strings.HasPrefix(norm, "/") || strings.HasPrefix(norm, "../") || norm == ".." || filepath.IsAbs(rp) {
			continue
		}
		if !seen[norm] {
			seen[norm] = true
			cleanPaths = append(cleanPaths, norm)
		}
	}
	sort.Strings(cleanPaths)

	for _, rel := range cleanPaths {
		if hasIgnoredDirSegment(rel) || hasSymlinkSegment(root, rel) {
			continue
		}
		absPath := filepath.Join(root, filepath.FromSlash(rel))
		fi, err := os.Lstat(absPath)
		if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
			continue
		}
		scanCandidateFile(absPath, rel, rel, fi, matcher, opts, &res)
	}

	return res, nil
}

func hasSymlinkSegment(root, rel string) bool {
	parts := strings.Split(rel, "/")
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		cur = filepath.Join(cur, parts[i])
		fi, err := os.Lstat(cur)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

func hasIgnoredDirSegment(rel string) bool {
	parts := strings.Split(rel, "/")
	for i := 0; i < len(parts)-1; i++ {
		if DefaultIgnoredDirs[parts[i]] {
			return true
		}
	}
	return false
}

func scanCandidateFile(absPath, display, rel string, fi fs.FileInfo, matcher *IgnoreMatcher, opts detector.Options, res *Result) {
	if matcher.Match(rel, false) {
		return
	}

	name := fi.Name()
	lowerName := strings.ToLower(name)
	if DefaultIgnoredFiles[lowerName] || strings.HasSuffix(lowerName, ".min.js") || strings.HasSuffix(lowerName, ".min.css") {
		return
	}

	ext := strings.ToLower(filepath.Ext(name))
	if SensitiveCertificateExts[ext] {
		res.FilesScanned++
		if f, ok := certFileFinding(display, ext, opts); ok {
			res.Findings = append(res.Findings, f)
		}
		return
	}

	if DefaultIgnoredExts[ext] {
		return
	}

	if fi.Size() == 0 || fi.Size() > maxFileSizeBytes {
		return
	}

	findings, scanned, _ := scanFile(absPath, display, opts)
	if scanned {
		res.FilesScanned++
	}
	if len(findings) > 0 {
		res.Findings = append(res.Findings, findings...)
	}
}

func certFileFinding(displayPath, ext string, opts detector.Options) (detector.Finding, bool) {
	rule := detector.RuleByID("LGPD015")
	if detector.SeverityRank(rule.Severity) < detector.SeverityRank(opts.MinSeverity) {
		return detector.Finding{}, false
	}
	return detector.Finding{
		RuleID:      rule.ID,
		RuleName:    rule.Name,
		Severity:    rule.Severity,
		File:        displayPath,
		Line:        1,
		Column:      1,
		Match:       "*" + ext,
		Message:     "Arquivo de certificado digital ICP-Brasil A1 / PKCS#12 (" + ext + ") versionado no repositório.",
		Article:     rule.Article,
		ContextHash: hashContext("binary-cert:" + ext),
	}, true
}

func normalizeDisplayPath(p string) string {
	s := filepath.ToSlash(filepath.Clean(p))
	return strings.TrimPrefix(s, "./")
}

func hashContext(line string) string {
	normalized := strings.Join(strings.Fields(line), " ")
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

func scanFile(absPath, displayPath string, opts detector.Options) ([]detector.Finding, bool, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 || fi.Size() > maxFileSizeBytes {
		return nil, false, nil
	}

	ext := strings.ToLower(filepath.Ext(absPath))
	webBundleExt := isMinifiableWebExt(ext)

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
	var sinkTracker detector.SinkTracker
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)

	lineNum := 0
	for sc.Scan() {
		lineNum++
		text := sc.Text()
		if webBundleExt && len(text) > minifiedLineMaxBytes {
			// Advance multi-line trackers so skipping a minified line cannot desync paren depth
			logTracker.AdvanceOnly(text)
			sinkTracker.AdvanceOnly(text)
			continue
		}
		lineFindings := detector.ScanLineWithTrackers(displayPath, lineNum, text, opts, &logTracker, &sinkTracker)
		if len(lineFindings) > 0 {
			ctxHash := hashContext(text)
			for i := range lineFindings {
				lineFindings[i].ContextHash = ctxHash
			}
			findings = append(findings, lineFindings...)
		}
	}

	return findings, true, sc.Err()
}

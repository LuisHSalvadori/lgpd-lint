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

type ignoreLayer struct {
	dir     string
	matcher *IgnoreMatcher
}

type ignoreChain struct {
	layers []ignoreLayer
}

func (c *ignoreChain) HasNegation() bool {
	if c == nil {
		return false
	}
	for _, l := range c.layers {
		if l.matcher.HasNegation() {
			return true
		}
	}
	return false
}

func (c *ignoreChain) Match(absPath string, isDir bool) bool {
	if c == nil || len(c.layers) == 0 {
		return false
	}
	ignored := false
	for _, l := range c.layers {
		rel, err := filepath.Rel(l.dir, absPath)
		if err != nil {
			continue
		}
		slashRel := filepath.ToSlash(rel)
		if slashRel == "." || slashRel == ".." || strings.HasPrefix(slashRel, "../") {
			continue
		}
		ignored = l.matcher.eval(slashRel, isDir, ignored)
	}
	return ignored
}

// loadIgnoreChain walks upward from startDir to the Git repository root (directory containing .git)
// and loads any ancestral .lgpdignore files in outermost-to-innermost order.
// If startDir is not inside a Git repository, only startDir's own .lgpdignore is loaded.
func loadIgnoreChain(startDir string) *ignoreChain {
	absStart, err := filepath.Abs(startDir)
	if err != nil {
		return &ignoreChain{}
	}
	absStart = filepath.Clean(absStart)

	var dirs []string
	foundGit := false
	cur := absStart
	for {
		dirs = append(dirs, cur)
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			foundGit = true
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if !foundGit {
		dirs = dirs[:1]
	}

	// Reverse so outermost ancestor (.git root) is evaluated first and startDir last.
	chain := &ignoreChain{}
	for i := len(dirs) - 1; i >= 0; i-- {
		m := LoadIgnoreFile(filepath.Join(dirs[i], ".lgpdignore"))
		if len(m.rules) > 0 {
			chain.layers = append(chain.layers, ignoreLayer{dir: dirs[i], matcher: m})
		}
	}
	return chain
}

// ScanPath scans a single regular file or recursively scans a directory.
// Symlinks, FIFOs, sockets, and device files are skipped to prevent root-escape and blocking DoS.
// If a .lgpdignore file exists in the root directory (or an ancestor up to the Git repo root),
// its rules (including ** and !negation) are respected.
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
		absRoot, absErr := filepath.Abs(root)
		// When invoked with explicit file paths inside a git repo or current workspace (e.g. pre-commit),
		// respect .lgpdignore, default ignored dirs/lockfiles/minified bundles, and binary extensions.
		var chain *ignoreChain
		relForIgnore := display
		if absErr == nil {
			chain = loadIgnoreChain(filepath.Dir(absRoot))
			if cwd, cwdErr := os.Getwd(); cwdErr == nil {
				if rel, relErr := filepath.Rel(cwd, absRoot); relErr == nil {
					slashRel := filepath.ToSlash(rel)
					if slashRel != ".." && !strings.HasPrefix(slashRel, "../") {
						relForIgnore = slashRel
						if len(chain.layers) == 0 {
							m := LoadIgnoreFile(filepath.Join(cwd, ".lgpdignore"))
							if len(m.rules) > 0 {
								chain.layers = append(chain.layers, ignoreLayer{dir: filepath.Clean(cwd), matcher: m})
							}
						}
					}
				}
			}
		}
		if hasIgnoredDirSegment(relForIgnore) {
			return res, nil
		}
		if err := scanCandidateFile(root, absRoot, display, info, chain, opts, &res); err != nil {
			return res, err
		}
		return res, nil
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return res, err
	}
	chain := loadIgnoreChain(absRoot)
	canSkipIgnoredDirs := !chain.HasNegation()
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
		absP := filepath.Join(absRoot, filepath.FromSlash(rel))

		if d.IsDir() {
			if p != root {
				if DefaultIgnoredDirs[d.Name()] {
					return filepath.SkipDir
				}
				if canSkipIgnoredDirs && chain.Match(absP, true) {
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
		return scanCandidateFile(p, absP, display, fi, chain, opts, &res)
	})

	return res, err
}

// ScanFiles scans a specific list of relative paths under root (used by --diff),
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

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return res, err
	}
	chain := loadIgnoreChain(absRoot)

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
		absPath := filepath.Join(absRoot, filepath.FromSlash(rel))
		diskPath := filepath.Join(root, filepath.FromSlash(rel))
		fi, err := os.Lstat(diskPath)
		if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
			continue
		}
		if err := scanCandidateFile(diskPath, absPath, rel, fi, chain, opts, &res); err != nil {
			return res, err
		}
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

func scanCandidateFile(diskPath, absPath, display string, fi fs.FileInfo, chain *ignoreChain, opts detector.Options, res *Result) error {
	if chain.Match(absPath, false) {
		return nil
	}

	name := fi.Name()
	lowerName := strings.ToLower(name)
	if DefaultIgnoredFiles[lowerName] || strings.HasSuffix(lowerName, ".min.js") || strings.HasSuffix(lowerName, ".min.css") {
		return nil
	}

	ext := strings.ToLower(filepath.Ext(name))
	if SensitiveCertificateExts[ext] {
		res.FilesScanned++
		if f, ok := certFileFinding(display, ext, opts); ok {
			res.Findings = append(res.Findings, f)
		}
		return nil
	}

	if DefaultIgnoredExts[ext] {
		return nil
	}

	if fi.Size() == 0 || fi.Size() > maxFileSizeBytes {
		return nil
	}

	findings, scanned, err := scanFile(diskPath, display, opts)
	if err != nil {
		return err
	}
	if scanned {
		res.FilesScanned++
	}
	if len(findings) > 0 {
		res.Findings = append(res.Findings, findings...)
	}
	return nil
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
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() == 0 || fi.Size() > maxFileSizeBytes {
		return nil, false, nil
	}

	ext := strings.ToLower(filepath.Ext(absPath))
	return scanReader(io.LimitReader(f, maxFileSizeBytes), displayPath, ext, opts)
}

func scanReader(r io.Reader, displayPath, ext string, opts detector.Options) ([]detector.Finding, bool, error) {
	header := make([]byte, 512)
	n, err := io.ReadFull(r, header)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, false, err
	}
	if n == 0 {
		return nil, false, nil
	}
	if bytes.IndexByte(header[:n], 0) != -1 {
		return nil, false, nil
	}

	webBundleExt := isMinifiableWebExt(ext)
	mr := io.MultiReader(bytes.NewReader(header[:n]), r)
	br := bufio.NewReaderSize(mr, 64*1024)

	var findings []detector.Finding
	var logTracker detector.LogTracker
	var sinkTracker detector.SinkTracker

	lineNum := 0
	for {
		rawLine, readErr := br.ReadBytes('\n')
		if readErr != nil && readErr != io.EOF {
			return findings, true, readErr
		}
		if len(rawLine) == 0 && readErr == io.EOF {
			break
		}
		rawLine = bytes.TrimSuffix(rawLine, []byte{'\n'})
		rawLine = bytes.TrimSuffix(rawLine, []byte{'\r'})

		lineNum++
		text := string(rawLine)
		if webBundleExt && len(text) > minifiedLineMaxBytes {
			// Advance multi-line trackers so skipping a minified line cannot desync paren depth
			logTracker.AdvanceOnly(text)
			sinkTracker.AdvanceOnly(text)
		} else {
			lineFindings := detector.ScanLineWithTrackers(displayPath, lineNum, text, opts, &logTracker, &sinkTracker)
			if len(lineFindings) > 0 {
				ctxHash := hashContext(text)
				for i := range lineFindings {
					lineFindings[i].ContextHash = ctxHash
				}
				findings = append(findings, lineFindings...)
			}
		}

		if readErr == io.EOF {
			break
		}
	}

	return findings, true, nil
}

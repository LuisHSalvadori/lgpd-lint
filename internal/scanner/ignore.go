package scanner

import (
	"bufio"
	"os"
	"path"
	"regexp"
	"strings"
)

type ignoreRule struct {
	negated  bool
	dirOnly  bool
	anchored bool // true if pattern had a leading '/' or internal '/'
	raw      string
	re       *regexp.Regexp
}

// IgnoreMatcher evaluates .lgpdignore rules in order (last match wins),
// supporting UTF-8 paths, recursive ** globs, root-anchored /rules, directory rules (dir/), and !negation.
type IgnoreMatcher struct {
	rules []ignoreRule
}

const maxIgnoreFileBytes = 1 * 1024 * 1024 // 1 MB

// LoadIgnoreFile reads a .lgpdignore file if present, refusing symlinks, non-regular files, and oversized files.
func LoadIgnoreFile(ignorePath string) *IgnoreMatcher {
	fi, err := os.Lstat(ignorePath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || fi.Size() > maxIgnoreFileBytes {
		return &IgnoreMatcher{}
	}
	f, err := os.Open(ignorePath)
	if err != nil {
		return &IgnoreMatcher{}
	}
	defer f.Close()
	if ffi, err := f.Stat(); err != nil || !ffi.Mode().IsRegular() || !os.SameFile(fi, ffi) {
		return &IgnoreMatcher{}
	}

	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return NewIgnoreMatcher(lines)
}

// NewIgnoreMatcher compiles a slice of .lgpdignore pattern lines.
func NewIgnoreMatcher(lines []string) *IgnoreMatcher {
	var rules []ignoreRule
	for i, raw := range lines {
		if i == 0 {
			raw = strings.TrimPrefix(raw, "\uFEFF")
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		negated := false
		if strings.HasPrefix(line, "!") {
			negated = true
			line = strings.TrimPrefix(line, "!")
			if line == "" {
				continue
			}
		}
		// Normalize Windows backslashes regardless of host OS
		line = strings.ReplaceAll(line, `\`, "/")
		dirOnly := strings.HasSuffix(line, "/")
		line = strings.TrimSuffix(line, "/")

		leadingSlash := strings.HasPrefix(line, "/")
		line = strings.TrimPrefix(line, "/")
		if line == "" {
			continue
		}

		anchored := leadingSlash || strings.Contains(line, "/")
		re := globToRegex(line)
		rules = append(rules, ignoreRule{
			negated:  negated,
			dirOnly:  dirOnly,
			anchored: anchored,
			raw:      line,
			re:       re,
		})
	}
	return &IgnoreMatcher{rules: rules}
}

// HasNegation reports whether any negation rule exists (meaning directories
// must still be traversed so negated files inside them can be un-ignored).
func (m *IgnoreMatcher) HasNegation() bool {
	if m == nil {
		return false
	}
	for _, r := range m.rules {
		if r.negated {
			return true
		}
	}
	return false
}

// Match returns true if relPath (slash-separated, relative to root) should be ignored.
func (m *IgnoreMatcher) Match(relPath string, isDir bool) bool {
	return m.eval(relPath, isDir, false)
}

func (m *IgnoreMatcher) eval(relPath string, isDir bool, ignored bool) bool {
	if m == nil || len(m.rules) == 0 {
		return ignored
	}
	relPath = strings.ReplaceAll(relPath, `\`, "/")
	relPath = strings.TrimPrefix(relPath, "./")
	base := path.Base(relPath)

	for _, r := range m.rules {
		if r.dirOnly {
			if isDir && ((r.anchored && r.re.MatchString(relPath)) || (!r.anchored && (r.re.MatchString(base) || r.re.MatchString(relPath)))) {
				ignored = !r.negated
				continue
			}
			if matchesDirPrefix(r, relPath) {
				ignored = !r.negated
			}
			continue
		}

		matched := false
		if r.anchored {
			matched = r.re.MatchString(relPath)
		} else {
			matched = r.re.MatchString(base) || r.re.MatchString(relPath)
		}
		// If a non-negated rule matched a parent directory (with or without trailing '/'),
		// children inside that directory are also ignored unless later un-ignored.
		if !matched && !r.negated && matchesDirPrefix(r, relPath) {
			matched = true
		}
		if matched {
			ignored = !r.negated
		}
	}
	return ignored
}

func matchesDirPrefix(r ignoreRule, relPath string) bool {
	parts := strings.Split(relPath, "/")
	for i := 0; i < len(parts)-1; i++ {
		prefix := strings.Join(parts[:i+1], "/")
		if r.anchored {
			if r.re.MatchString(prefix) {
				return true
			}
		} else {
			if r.re.MatchString(parts[i]) || r.re.MatchString(prefix) {
				return true
			}
		}
	}
	return false
}

// globToRegex converts a gitignore-style glob supporting UTF-8 runes, *, ?, and ** into a regexp.
func globToRegex(glob string) *regexp.Regexp {
	runes := []rune(glob)
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(runes); i++ {
		if runes[i] == '*' {
			if i+1 < len(runes) && runes[i+1] == '*' {
				if i+2 < len(runes) && runes[i+2] == '/' {
					b.WriteString("(?:.+/)?")
					i += 2
				} else {
					b.WriteString(".*")
					i++
				}
			} else {
				b.WriteString("[^/]*")
			}
		} else if runes[i] == '?' {
			b.WriteString("[^/]")
		} else {
			b.WriteString(regexp.QuoteMeta(string(runes[i])))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

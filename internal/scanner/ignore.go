package scanner

import (
	"bufio"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

type ignoreRule struct {
	negated bool
	dirOnly bool
	raw     string
	re      *regexp.Regexp
	hasSlash bool
}

// IgnoreMatcher evaluates .lgpdignore rules in order (last match wins),
// supporting recursive ** globs, directory rules (dir/), and !negation.
type IgnoreMatcher struct {
	rules []ignoreRule
}

// LoadIgnoreFile reads a .lgpdignore file if present.
func LoadIgnoreFile(ignorePath string) *IgnoreMatcher {
	f, err := os.Open(ignorePath)
	if err != nil {
		return &IgnoreMatcher{}
	}
	defer f.Close()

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
	for _, raw := range lines {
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
		line = filepath.ToSlash(line)
		dirOnly := strings.HasSuffix(line, "/")
		line = strings.TrimSuffix(line, "/")
		line = strings.TrimPrefix(line, "/")

		re := globToRegex(line)
		rules = append(rules, ignoreRule{
			negated:  negated,
			dirOnly:  dirOnly,
			raw:      line,
			re:       re,
			hasSlash: strings.Contains(line, "/"),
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
	if m == nil || len(m.rules) == 0 {
		return false
	}
	relPath = filepath.ToSlash(relPath)
	base := path.Base(relPath)

	ignored := false
	for _, r := range m.rules {
		if r.dirOnly && !isDir {
			// Also ignore files inside a directory matched by a dirOnly rule
			if matchesDirPrefix(r, relPath) {
				ignored = !r.negated
			}
			continue
		}

		matched := false
		if r.hasSlash {
			matched = r.re.MatchString(relPath)
		} else {
			matched = r.re.MatchString(base) || r.re.MatchString(relPath)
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
		if r.hasSlash {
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

// globToRegex converts a gitignore-style glob supporting *, ?, and ** into a regexp.
func globToRegex(glob string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		if glob[i] == '*' {
			if i+1 < len(glob) && glob[i+1] == '*' {
				// Handle "**/": matches zero or more directories
				if i+2 < len(glob) && glob[i+2] == '/' {
					b.WriteString("(?:.+/)?")
					i += 2
				} else {
					b.WriteString(".*")
					i++
				}
			} else {
				b.WriteString("[^/]*")
			}
		} else if glob[i] == '?' {
			b.WriteString("[^/]")
		} else {
			b.WriteString(regexp.QuoteMeta(string(glob[i])))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

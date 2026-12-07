package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// GitChangedFiles returns the canonical base directory (matching target) and paths
// relative to baseDir that are staged (staged=true) or modified compared to diffRef.
// Uses `git diff -z` so filenames with spaces, quotes, and UTF-8 are handled safely.
func GitChangedFiles(target string, staged bool, diffRef string) (baseDir string, relPaths []string, err error) {
	if staged && diffRef != "" {
		return "", nil, errors.New("não é possível usar --staged e --diff ao mesmo tempo")
	}
	if !staged && diffRef == "" {
		return "", nil, errors.New("informe --staged ou --diff <ref>")
	}

	if diffRef != "" {
		if strings.HasPrefix(diffRef, "-") || strings.ContainsAny(diffRef, "\x00\r\n") {
			return "", nil, fmt.Errorf("referência git inválida: %q", diffRef)
		}
	}

	gitPath, err := exec.LookPath("git")
	if err != nil {
		return "", nil, errors.New("git não encontrado no PATH")
	}

	// Reject explicit symlink targets consistent with ScanPath
	if lfi, lerr := os.Lstat(target); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("recusado: caminho simbólico %q não é seguido por segurança", target)
	}

	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", nil, err
	}
	// Resolve parent symlinks (e.g. macOS /var -> /private/var) so filepath.Rel matches git rev-parse
	if resolved, rerr := filepath.EvalSymlinks(absTarget); rerr == nil {
		absTarget = resolved
	}

	workDir := absTarget
	if fi, statErr := os.Stat(absTarget); statErr == nil && !fi.IsDir() {
		workDir = filepath.Dir(absTarget)
	}

	topCmd := exec.Command(gitPath, "-C", workDir, "rev-parse", "--show-toplevel")
	topOut, err := topCmd.Output()
	if err != nil {
		return "", nil, fmt.Errorf("%q não está dentro de um repositório Git válido", target)
	}
	repoRoot := filepath.Clean(strings.TrimSpace(string(topOut)))
	if resolvedRoot, rerr := filepath.EvalSymlinks(repoRoot); rerr == nil {
		repoRoot = resolvedRoot
	}

	relScope, err := filepath.Rel(repoRoot, absTarget)
	if err != nil || relScope == "" {
		relScope = "."
	}
	relScope = filepath.ToSlash(relScope)

	var args []string
	if staged {
		args = []string{"-C", repoRoot, "diff", "-z", "--cached", "--name-only", "--diff-filter=ACMR", "--", relScope}
	} else {
		rangeSpec := diffRef
		if !strings.Contains(rangeSpec, "..") && !strings.EqualFold(rangeSpec, "HEAD") {
			rangeSpec = diffRef + "...HEAD"
		}
		args = []string{"-C", repoRoot, "diff", "-z", "--name-only", "--diff-filter=ACMR", rangeSpec, "--", relScope}
	}

	diffCmd := exec.Command(gitPath, args...)
	out, err := diffCmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			return "", nil, fmt.Errorf("falha ao executar git diff: %s", strings.TrimSpace(string(exitErr.Stderr)))
		}
		return "", nil, fmt.Errorf("falha ao executar git diff: %w", err)
	}

	// Return paths relative to workDir (target dir) so baseline fingerprints match ScanPath(target)
	baseDir = workDir
	for _, chunk := range bytes.Split(out, []byte{0}) {
		if len(chunk) == 0 {
			continue
		}
		absChanged := filepath.Join(repoRoot, filepath.FromSlash(string(chunk)))
		relToBase, relErr := filepath.Rel(baseDir, absChanged)
		if relErr != nil {
			continue
		}
		relPaths = append(relPaths, filepath.ToSlash(relToBase))
	}
	return baseDir, relPaths, nil
}

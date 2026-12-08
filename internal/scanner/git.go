package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
)

func resolveGitContext(target string) (gitPath, repoRoot, workDir, relScope string, err error) {
	gitPath, err = exec.LookPath("git")
	if err != nil {
		return "", "", "", "", errors.New("git não encontrado no PATH")
	}

	// Reject explicit symlink targets consistent with ScanPath
	if lfi, lerr := os.Lstat(target); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
		return "", "", "", "", fmt.Errorf("recusado: caminho simbólico %q não é seguido por segurança", target)
	}

	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", "", "", "", err
	}
	// Resolve parent symlinks (e.g. macOS /var -> /private/var) so filepath.Rel matches git rev-parse
	if resolved, rerr := filepath.EvalSymlinks(absTarget); rerr == nil {
		absTarget = resolved
	} else if parentResolved, perr := filepath.EvalSymlinks(filepath.Dir(absTarget)); perr == nil {
		absTarget = filepath.Join(parentResolved, filepath.Base(absTarget))
	}

	workDir = absTarget
	if fi, statErr := os.Stat(absTarget); statErr != nil || !fi.IsDir() {
		workDir = filepath.Dir(absTarget)
	}

	topCmd := exec.Command(gitPath, "-C", workDir, "rev-parse", "--show-toplevel")
	topOut, err := topCmd.Output()
	if err != nil {
		return "", "", "", "", fmt.Errorf("%q não está dentro de um repositório Git válido", target)
	}
	repoRoot = filepath.Clean(strings.TrimSpace(string(topOut)))
	if resolvedRoot, rerr := filepath.EvalSymlinks(repoRoot); rerr == nil {
		repoRoot = resolvedRoot
	}

	relScope, err = filepath.Rel(repoRoot, absTarget)
	if err != nil || relScope == "" {
		relScope = "."
	}
	relScope = filepath.ToSlash(relScope)
	return gitPath, repoRoot, workDir, relScope, nil
}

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

	gitPath, repoRoot, workDir, relScope, err := resolveGitContext(target)
	if err != nil {
		return "", nil, err
	}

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

type stagedEntry struct {
	gitRelPath string
	relToBase  string
	absPath    string
}

// ScanStaged scans the exact content staged in the Git index (via `git show :<path>`),
// NOT the working-tree files on disk, while respecting .lgpdignore (including ancestral
// rules up to the Git repo root), default ignored dirs/files/exts, binary/minified checks,
// and the 10 MB file size cap.
func ScanStaged(target string, opts detector.Options) (Result, error) {
	res := Result{
		Findings: []detector.Finding{},
	}

	gitPath, repoRoot, baseDir, relScope, err := resolveGitContext(target)
	if err != nil {
		return res, err
	}

	diffCmd := exec.Command(gitPath, "-C", repoRoot, "diff", "-z", "--cached", "--raw", "--diff-filter=ACMR", "--", relScope)
	out, err := diffCmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			return res, fmt.Errorf("falha ao executar git diff: %s", strings.TrimSpace(string(exitErr.Stderr)))
		}
		return res, fmt.Errorf("falha ao executar git diff: %w", err)
	}
	if len(out) == 0 {
		return res, nil
	}

	chunks := bytes.Split(out, []byte{0})
	seen := make(map[string]bool)
	var entries []stagedEntry

	for i := 0; i < len(chunks); {
		if len(chunks[i]) == 0 {
			i++
			continue
		}
		meta := string(chunks[i])
		fields := strings.Fields(strings.TrimPrefix(meta, ":"))
		if len(fields) < 5 {
			i++
			continue
		}
		newMode := fields[1]
		status := fields[4]

		var gitRelPath string
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			if i+2 >= len(chunks) {
				break
			}
			gitRelPath = string(chunks[i+2])
			i += 3
		} else {
			if i+1 >= len(chunks) {
				break
			}
			gitRelPath = string(chunks[i+1])
			i += 2
		}

		// Only scan regular files in the Git index (skip symlinks 120000 and submodules 160000)
		if newMode != "100644" && newMode != "100755" {
			continue
		}
		if gitRelPath == "" {
			continue
		}

		absChanged := filepath.Join(repoRoot, filepath.FromSlash(gitRelPath))
		relToBase, relErr := filepath.Rel(baseDir, absChanged)
		if relErr != nil {
			continue
		}
		normRel := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(relToBase)), "./")
		if normRel == "" || normRel == "." || normRel == ".." || strings.HasPrefix(normRel, "/") || strings.HasPrefix(normRel, "../") {
			continue
		}
		if !seen[normRel] {
			seen[normRel] = true
			entries = append(entries, stagedEntry{
				gitRelPath: gitRelPath,
				relToBase:  normRel,
				absPath:    absChanged,
			})
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].relToBase < entries[j].relToBase
	})

	chain := loadIgnoreChain(baseDir)

	for _, e := range entries {
		if hasIgnoredDirSegment(e.relToBase) {
			continue
		}
		if chain.Match(e.absPath, false) {
			continue
		}

		name := path.Base(e.relToBase)
		lowerName := strings.ToLower(name)
		if DefaultIgnoredFiles[lowerName] || strings.HasSuffix(lowerName, ".min.js") || strings.HasSuffix(lowerName, ".min.css") {
			continue
		}

		ext := strings.ToLower(path.Ext(name))
		if SensitiveCertificateExts[ext] {
			res.FilesScanned++
			if f, ok := certFileFinding(e.relToBase, ext, opts); ok {
				res.Findings = append(res.Findings, f)
			}
			continue
		}
		if DefaultIgnoredExts[ext] {
			continue
		}

		data, oversized, showErr := readGitIndexBlob(gitPath, repoRoot, e.gitRelPath, maxFileSizeBytes)
		if showErr != nil {
			return res, showErr
		}
		if oversized || len(data) == 0 {
			continue
		}

		findings, scanned, scanErr := scanReader(bytes.NewReader(data), e.relToBase, ext, opts)
		if scanErr != nil {
			return res, scanErr
		}
		if scanned {
			res.FilesScanned++
		}
		if len(findings) > 0 {
			res.Findings = append(res.Findings, findings...)
		}
	}

	return res, nil
}

func readGitIndexBlob(gitPath, repoRoot, gitRelPath string, maxBytes int64) ([]byte, bool, error) {
	cmd := exec.Command(gitPath, "-C", repoRoot, "show", ":"+gitRelPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false, err
	}
	if err := cmd.Start(); err != nil {
		return nil, false, fmt.Errorf("falha ao iniciar git show para %q: %w", gitRelPath, err)
	}

	data, readErr := io.ReadAll(io.LimitReader(stdout, maxBytes+1))
	if int64(len(data)) > maxBytes {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, true, nil
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, false, readErr
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, false, fmt.Errorf("falha ao ler conteúdo staged %q: %s", gitRelPath, msg)
		}
		return nil, false, fmt.Errorf("falha ao ler conteúdo staged %q: %w", gitRelPath, waitErr)
	}
	return data, false, nil
}

package scanner

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
)

func TestScanPath(t *testing.T) {
	dir := t.TempDir()

	// Create a normal file with PII
	sample := filepath.Join(dir, "clientes.csv")
	content := "nome,cpf,email\nMaria,529.982.247-25,maria@empresa.com.br\n"
	if err := os.WriteFile(sample, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// Create an ignored directory that must be skipped
	ignoredDir := filepath.Join(dir, "node_modules")
	if err := os.Mkdir(ignoredDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ignoredDir, "leak.js"), []byte("529.982.247-25"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Create a binary file that must be skipped
	if err := os.WriteFile(filepath.Join(dir, "data.dat"), []byte{0x00, 0x01, '5', '2', '9'}, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ScanPath(dir, detector.DefaultOptions())
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	if res.FilesScanned != 1 {
		t.Fatalf("expected 1 scanned file, got %d", res.FilesScanned)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("expected 2 findings (CPF + email), got %d: %+v", len(res.Findings), res.Findings)
	}
}

func TestScanPathRespectsLGPDignore(t *testing.T) {
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, ".lgpdignore"), []byte("*_fixture.csv\nfixtures/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "users_fixture.csv"), []byte("529.982.247-25"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixDir := filepath.Join(dir, "fixtures")
	if err := os.Mkdir(fixDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixDir, "dump.sql"), []byte("529.982.247-25"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "real.txt"), []byte("529.982.247-25"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ScanPath(dir, detector.DefaultOptions())
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].File != "real.txt" {
		t.Fatalf("expected only real.txt finding, got: %+v", res.Findings)
	}
}

func TestIgnoreRecursiveGlobAndNegation(t *testing.T) {
	dir := t.TempDir()

	ignoreContent := "**/testdata/**\n!a/testdata/keep.csv\n"
	if err := os.WriteFile(filepath.Join(dir, ".lgpdignore"), []byte(ignoreContent), 0o600); err != nil {
		t.Fatal(err)
	}

	td := filepath.Join(dir, "a", "testdata")
	if err := os.MkdirAll(td, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "skip.csv"), []byte("529.982.247-25"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "keep.csv"), []byte("529.982.247-25"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ScanPath(dir, detector.DefaultOptions())
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].File != "a/testdata/keep.csv" {
		t.Fatalf("expected only negated a/testdata/keep.csv finding, got: %+v", res.Findings)
	}
}

func TestIgnoreUTF8RootAnchorAndDirWithoutSlash(t *testing.T) {
	m := NewIgnoreMatcher([]string{
		"\uFEFFrelatórios/*.csv",
		"/root_only.csv",
		"fixtures",
		"!other/keep.csv",
	})
	if !m.Match("relatórios/dados.csv", false) {
		t.Fatal("expected UTF-8 pattern relatórios/*.csv to match")
	}
	if !m.Match("root_only.csv", false) {
		t.Fatal("expected /root_only.csv to match at root")
	}
	if m.Match("sub/root_only.csv", false) {
		t.Fatal("expected /root_only.csv NOT to match in subdirectory")
	}
	if !m.Match("fixtures/leak.csv", false) {
		t.Fatal("expected dir rule without trailing slash to ignore child file even when negation exists")
	}
}

func TestScanDetectsPFXAndSkipsLockfiles(t *testing.T) {
	dir := t.TempDir()

	// Binary .pfx certificate with null bytes must still be flagged as LGPD015
	if err := os.WriteFile(filepath.Join(dir, "empresa_a1.pfx"), []byte{0x30, 0x82, 0x00, 0x01}, 0o600); err != nil {
		t.Fatal(err)
	}
	// Lockfiles and minified JS must be skipped by default
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte("529.982.247-25"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.min.js"), []byte("529.982.247-25"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ScanPath(dir, detector.DefaultOptions())
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "LGPD015" {
		t.Fatalf("expected only 1 LGPD015 finding for .pfx, got: %+v", res.Findings)
	}
}

func TestScanSkipsModernBuildDirsAndMinifiedWebBundles(t *testing.T) {
	dir := t.TempDir()

	// Next.js static export out/ and .vercel/ must be skipped by default
	for _, buildDir := range []string{"out", ".vercel", ".wrangler", ".svelte-kit"} {
		p := filepath.Join(dir, buildDir)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "index.html"), []byte("529.982.247-25"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Minified JS bundle WITHOUT ".min.js" suffix (> 16 KB single line) must be skipped
	bigChunk := make([]byte, 17000)
	for i := range bigChunk {
		bigChunk[i] = 'a'
	}
	copy(bigChunk[16500:], "529.982.247-25")
	if err := os.WriteFile(filepath.Join(dir, "chunk-abc123.js"), bigChunk, 0o600); err != nil {
		t.Fatal(err)
	}

	// File with a long line 1 (>16 KB) followed by a normal line 2 MUST still scan line 2 (no whole-file bypass)
	multiLine := append(append([]byte{}, bigChunk...), []byte("\nconst cpf = '529.982.247-25';\n")...)
	if err := os.WriteFile(filepath.Join(dir, "hybrid.js"), multiLine, 0o600); err != nil {
		t.Fatal(err)
	}

	// Single-line JSON data dump (> 16 KB) must STILL be scanned (never skipped as web bundle)
	bigJSON := make([]byte, 17000)
	for i := range bigJSON {
		bigJSON[i] = ' '
	}
	copy(bigJSON[0:], `{"cpf":"529.982.247-25"}`)
	if err := os.WriteFile(filepath.Join(dir, "dump.json"), bigJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ScanPath(dir, detector.DefaultOptions())
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("expected 2 findings (dump.json + hybrid.js line 2), got %d: %+v", len(res.Findings), res.Findings)
	}
}

func TestScanLongLineOver2MBDoesNotBypassFollowingLines(t *testing.T) {
	dir := t.TempDir()

	// Line 1 is > 2.5 MB (exceeding old 2 MB bufio.Scanner cap), line 2 has a valid CPF.
	longPad := bytes.Repeat([]byte("a"), 2*1024*1024+512*1024)
	content := append(append([]byte{}, longPad...), []byte("\ncpf=529.982.247-25\n")...)
	p := filepath.Join(dir, "huge_line.txt")
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}

	// Also verify a single > 2.5 MB JSON line with PII at the end is detected.
	jsonContent := append(append([]byte(`{"pad":"`), longPad...), []byte(`","cpf":"111.444.777-35"}`)...)
	jp := filepath.Join(dir, "huge_line.json")
	if err := os.WriteFile(jp, jsonContent, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ScanPath(dir, detector.DefaultOptions())
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("expected 2 CPF findings across >2MB-line files, got %d: %+v", len(res.Findings), res.Findings)
	}
}

func TestScanSubdirectoryRespectsAncestralLGPDignore(t *testing.T) {
	repo := t.TempDir()
	// Simulate a git repository root with .git and .lgpdignore
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".lgpdignore"), []byte("sub/ignored.csv\n*.skip.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sub := filepath.Join(repo, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "ignored.csv"), []byte("529.982.247-25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "data.skip.txt"), []byte("529.982.247-25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "active.csv"), []byte("529.982.247-25\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := ScanPath(sub, detector.DefaultOptions())
	if err != nil {
		t.Fatalf("ScanPath(sub) failed: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].File != "active.csv" {
		t.Fatalf("expected only active.csv finding when scanning sub, got: %+v", res.Findings)
	}

	resFiles, err := ScanFiles(sub, []string{"ignored.csv", "data.skip.txt", "active.csv"}, detector.DefaultOptions())
	if err != nil {
		t.Fatalf("ScanFiles(sub) failed: %v", err)
	}
	if len(resFiles.Findings) != 1 || resFiles.Findings[0].File != "active.csv" {
		t.Fatalf("expected only active.csv finding in ScanFiles(sub), got: %+v", resFiles.Findings)
	}
}

func TestScanStagedReadsGitIndexNotWorkingTree(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}

	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command(gitPath, append([]string{"-C", repo}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test User")

	// Initial commit with .lgpdignore
	if err := os.WriteFile(filepath.Join(repo, ".lgpdignore"), []byte("ignored_staged.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".lgpdignore", "README.md")
	runGit("commit", "-m", "init")

	// (a) Stage PII, then overwrite working tree with clean content -> MUST be detected by ScanStaged
	stagedLeak := filepath.Join(repo, "staged_leak.txt")
	if err := os.WriteFile(stagedLeak, []byte("cpf=529.982.247-25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "staged_leak.txt")
	if err := os.WriteFile(stagedLeak, []byte("clean working tree content\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// (b) Stage clean content, then add PII in working tree -> MUST NOT be flagged by ScanStaged
	cleanStaged := filepath.Join(repo, "clean_staged.txt")
	if err := os.WriteFile(cleanStaged, []byte("clean staged content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "clean_staged.txt")
	if err := os.WriteFile(cleanStaged, []byte("cpf=111.444.777-35\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// (c) Ignored staged file -> MUST be skipped via .lgpdignore
	ignoredStaged := filepath.Join(repo, "ignored_staged.txt")
	if err := os.WriteFile(ignoredStaged, []byte("cpf=529.982.247-25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "ignored_staged.txt")

	res, err := ScanStaged(repo, detector.DefaultOptions())
	if err != nil {
		t.Fatalf("ScanStaged failed: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected exactly 1 finding (staged_leak.txt from index), got %d: %+v", len(res.Findings), res.Findings)
	}
	if res.Findings[0].File != "staged_leak.txt" || !strings.EqualFold(res.Findings[0].RuleID, "LGPD001") {
		t.Fatalf("unexpected staged finding: %+v", res.Findings[0])
	}
}

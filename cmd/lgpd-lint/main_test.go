package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIScanFlagsAfterTarget(t *testing.T) {
	dir := t.TempDir()
	sample := filepath.Join(dir, "clientes.csv")
	if err := os.WriteFile(sample, []byte("Ana,529.982.247-25\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", dir, "--format", "json", "--fail-on", "high"}, strings.NewReader(""), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit code 1 for high finding, got %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"rule_id": "LGPD001"`) {
		t.Fatalf("expected JSON output with LGPD001, got:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"scan", dir, "--fail-on", "none"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0 with --fail-on none, got %d", code)
	}
}

func TestCLIMaskAndSealStdinRoundTrip(t *testing.T) {
	dir := t.TempDir()

	// Mask test
	inCSV := filepath.Join(dir, "in.csv")
	outCSV := filepath.Join(dir, "out.csv")
	if err := os.WriteFile(inCSV, []byte("52998224725,11144477735\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"mask", inCSV, "--out", outCSV}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("mask failed with code %d: %s", code, stderr.String())
	}
	maskedBytes, err := os.ReadFile(outCSV)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(maskedBytes), "52998224725") || strings.Contains(string(maskedBytes), "11144477735") {
		t.Fatalf("expected both adjacent CPFs to be masked, got: %s", string(maskedBytes))
	}

	// Seal + Unseal via --passphrase-stdin
	envFile := filepath.Join(dir, ".env")
	sealedFile := filepath.Join(dir, ".env.sealed")
	restoredFile := filepath.Join(dir, ".env.restored")
	orig := "APP_NAME=demo\nDB_PASS=segredo123\n"
	if err := os.WriteFile(envFile, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"seal", envFile, "--keys", "DB_PASS", "--passphrase-stdin", "--out", sealedFile}, strings.NewReader("master-secret\n"), &stdout, &stderr); code != 0 {
		t.Fatalf("seal failed with code %d: %s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"unseal", sealedFile, "--passphrase-stdin", "--out", restoredFile}, strings.NewReader("master-secret\n"), &stdout, &stderr); code != 0 {
		t.Fatalf("unseal failed with code %d: %s", code, stderr.String())
	}
	restoredBytes, err := os.ReadFile(restoredFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredBytes) != orig {
		t.Fatalf("round-trip mismatch:\nwant:\n%s\ngot:\n%s", orig, string(restoredBytes))
	}
}

func TestCLIRulesAndUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"rules"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("rules failed: %d", code)
	}
	if !strings.Contains(stdout.String(), "LGPD009") {
		t.Fatalf("expected LGPD009 in rules output")
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"comando-invalido"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit code 2 for unknown command, got %d", code)
	}
}

func TestCLISecurityAndUXRegressions(t *testing.T) {
	dir := t.TempDir()

	// 1. Subcommand --help returns 0
	var stdout, stderr bytes.Buffer
	if code := run([]string{"scan", "--help"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("expected exit code 0 for scan --help, got %d", code)
	}

	// 2. Invalid --format must NOT create stray --out file
	stray := filepath.Join(dir, "stray.out")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"scan", dir, "--format", "xml", "--out", stray}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit code 2 for invalid format, got %d", code)
	}
	if _, err := os.Stat(stray); err == nil {
		t.Fatal("stray output file was created despite invalid --format")
	}

	// 3. Conflicting --out and --in-place in mask must fail with code 2
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"mask", "--in-place", "--out", stray, "any.csv"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit code 2 for --in-place + --out, got %d", code)
	}

	// 4. "--" preserves positional filenames starting with "-"
	dashFile := filepath.Join(dir, "-clientes.csv")
	if err := os.WriteFile(dashFile, []byte("529.982.247-25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origWD, _ := os.Getwd()
	_ = os.Chdir(dir)
	defer func() { _ = os.Chdir(origWD) }()

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"scan", "--format", "json", "--fail-on", "none", "--", "-clientes.csv"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("expected exit code 0 scanning -clientes.csv after --, got %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"rule_id": "LGPD001"`) {
		t.Fatalf("expected LGPD001 in output for -clientes.csv, got:\n%s", stdout.String())
	}
}

func TestCLIInventoryAndBaselineFlow(t *testing.T) {
	dir := t.TempDir()

	// 1. Inventory CLI test (Markdown + JSON + CSV)
	sqlFile := filepath.Join(dir, "schema.sql")
	if err := os.WriteFile(sqlFile, []byte("CREATE TABLE users (\n  cpf VARCHAR(11),\n  cns VARCHAR(15)\n);\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mdOut := filepath.Join(dir, "ROPA.md")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"inventory", dir, "--format", "markdown", "--out", mdOut}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("inventory failed: code=%d stderr=%s", code, stderr.String())
	}
	mdBytes, err := os.ReadFile(mdOut)
	if err != nil || !strings.Contains(string(mdBytes), "ROPA (Art. 37 LGPD)") {
		t.Fatalf("unexpected ROPA.md content: err=%v content=%s", err, string(mdBytes))
	}

	// 2. Baseline write + filter flow
	leakFile := filepath.Join(dir, "legacy.csv")
	if err := os.WriteFile(leakFile, []byte("Ana,529.982.247-25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseFile := filepath.Join(dir, ".lgpd-baseline.json")

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"scan", dir, "--write-baseline", baseFile}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("write-baseline failed: code=%d stderr=%s", code, stderr.String())
	}

	// With baseline, legacy finding is silenced -> exit code 0!
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"scan", dir, "--baseline", baseFile, "--fail-on", "high"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("expected exit code 0 with baseline silencing legacy finding, got %d (stderr: %s)", code, stderr.String())
	}

	// Add a NEW leak -> exit code 1!
	if err := os.WriteFile(filepath.Join(dir, "new_leak.csv"), []byte("Bob,111.444.777-35\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"scan", dir, "--baseline", baseFile, "--fail-on", "high"}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit code 1 for NEW finding not in baseline, got %d", code)
	}

	// Dangling value flag at end must fail with code 2 and NOT create a file named "--"
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"scan", dir, "--out"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit code 2 for dangling --out flag, got %d", code)
	}
	if _, err := os.Stat("--"); err == nil {
		_ = os.Remove("--")
		t.Fatal("dangling --out flag created stray file named '--'")
	}

	// Multiple positional file arguments must all be scanned (pre-commit compatibility)
	f1 := filepath.Join(dir, "clean.txt")
	f2 := filepath.Join(dir, "dirty.txt")
	_ = os.WriteFile(f1, []byte("hello world\n"), 0o600)
	_ = os.WriteFile(f2, []byte("529.982.247-25\n"), 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"scan", "--fail-on", "high", f1, f2}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit code 1 scanning multiple positional args (f1 clean, f2 dirty), got %d", code)
	}
}

func TestCLISealAndUnsealZeroCountStillWritesOutFile(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, ".env")
	orig := "APP_NAME=demo\n"
	if err := os.WriteFile(envFile, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	// seal with --keys matching nothing must still write --out and warn on stderr
	sealOut := filepath.Join(dir, "nested", ".env.sealed")
	var stdout, stderr bytes.Buffer
	code := run([]string{"seal", envFile, "--keys", "NONEXISTENT", "--passphrase-stdin", "--out", sealOut}, strings.NewReader("master-key\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0 for seal with count=0, got %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Aviso:") {
		t.Errorf("expected warning on stderr, got: %q", stderr.String())
	}
	gotSeal, err := os.ReadFile(sealOut)
	if err != nil || string(gotSeal) != orig {
		t.Fatalf("expected --out file to exist with unchanged content: err=%v got=%q", err, string(gotSeal))
	}

	// unseal with 0 encrypted vars must still write --out and warn on stderr
	unsealOut := filepath.Join(dir, "nested2", ".env.unsealed")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"unseal", envFile, "--passphrase-stdin", "--out", unsealOut}, strings.NewReader("master-key\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0 for unseal with count=0, got %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "Aviso:") {
		t.Errorf("expected warning on stderr, got: %q", stderr.String())
	}
	gotUnseal, err := os.ReadFile(unsealOut)
	if err != nil || string(gotUnseal) != orig {
		t.Fatalf("expected --out file to exist with unchanged content: err=%v got=%q", err, string(gotUnseal))
	}
}

func TestCLIAtomicWriteNestedReportDir(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "reports", "lgpd.sarif")
	if err := atomicWriteFile(outPath, []byte(`{"version":"2.1.0"}`), 0o644); err != nil {
		t.Fatalf("atomicWriteFile failed: %v", err)
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected report file to exist: %v", err)
	}
}

func TestCLIMCPRootFlag(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lgpd_scan","arguments":{"path":".."}}}` + "\n"
	code := run([]string{"mcp", "--root", dir}, strings.NewReader(req), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0 for mcp --root, got %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "-32602") {
		t.Fatalf("expected JSON-RPC -32602 error for path escaping --root, got: %s", stdout.String())
	}
}

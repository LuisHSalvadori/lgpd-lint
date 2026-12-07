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

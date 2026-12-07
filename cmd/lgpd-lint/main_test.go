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
	code := run([]string{"scan", dir, "--format", "json", "--fail-on", "high"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("expected exit code 1 for high finding, got %d (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"rule_id": "LGPD001"`) {
		t.Fatalf("expected JSON output with LGPD001, got:\n%s", stdout.String())
	}

	// Same scan with --fail-on none should return 0
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"scan", dir, "--fail-on", "none"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit code 0 with --fail-on none, got %d", code)
	}
}

func TestCLIMaskAndSealRoundTrip(t *testing.T) {
	dir := t.TempDir()

	// Mask test
	inCSV := filepath.Join(dir, "in.csv")
	outCSV := filepath.Join(dir, "out.csv")
	if err := os.WriteFile(inCSV, []byte("52998224725,11144477735\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"mask", inCSV, "--out", outCSV}, &stdout, &stderr); code != 0 {
		t.Fatalf("mask failed with code %d: %s", code, stderr.String())
	}
	maskedBytes, err := os.ReadFile(outCSV)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(maskedBytes), "52998224725") || strings.Contains(string(maskedBytes), "11144477735") {
		t.Fatalf("expected both adjacent CPFs to be masked, got: %s", string(maskedBytes))
	}

	// Seal + Unseal test
	envFile := filepath.Join(dir, ".env")
	sealedFile := filepath.Join(dir, ".env.sealed")
	restoredFile := filepath.Join(dir, ".env.restored")
	orig := "APP_NAME=demo\nDB_PASS=segredo123\n"
	if err := os.WriteFile(envFile, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"seal", envFile, "--keys", "DB_PASS", "--passphrase", "master", "--out", sealedFile}, &stdout, &stderr); code != 0 {
		t.Fatalf("seal failed with code %d: %s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"unseal", sealedFile, "--passphrase", "master", "--out", restoredFile}, &stdout, &stderr); code != 0 {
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
	if code := run([]string{"rules"}, &stdout, &stderr); code != 0 {
		t.Fatalf("rules failed: %d", code)
	}
	if !strings.Contains(stdout.String(), "LGPD006") {
		t.Fatalf("expected LGPD006 in rules output")
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"comando-invalido"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit code 2 for unknown command, got %d", code)
	}
}

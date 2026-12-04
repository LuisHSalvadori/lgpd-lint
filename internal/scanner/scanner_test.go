package scanner

import (
	"os"
	"path/filepath"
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

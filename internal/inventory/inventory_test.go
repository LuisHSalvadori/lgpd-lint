package inventory

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInventoryAllFiveParsersAndFilters(t *testing.T) {
	dir := t.TempDir()

	// 1. SQL DDL
	sqlContent := `
CREATE TABLE patients (
    id SERIAL PRIMARY KEY,
    user_id INT NOT NULL,
    cpf VARCHAR(11) NOT NULL,
    cns VARCHAR(15) NOT NULL,
    email_verified BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP
);
`
	if err := os.WriteFile(filepath.Join(dir, "001_patients.sql"), []byte(sqlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Prisma
	prismaContent := `
model Customer {
  id            Int      @id @default(autoincrement())
  email         String
  passwordHash  String   @map("password_hash")
  targetUrl     String
  orders        Order[]
}
`
	if err := os.WriteFile(filepath.Join(dir, "schema.prisma"), []byte(prismaContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Go struct
	goContent := `package models

type Aluno struct {
	ID               int    ` + "`json:\"id\"`" + `
	NomeCompleto     string ` + "`db:\"nome_completo\"`" + `
	ResponsavelLegal string ` + "`db:\"responsavel_legal\"`" + `
	HasPassword      bool   ` + "`db:\"has_password\"`" + `
}
`
	if err := os.WriteFile(filepath.Join(dir, "aluno.go"), []byte(goContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. TypeScript interface
	tsContent := `
export interface PaymentProfile {
  chavePix: string;
  apisAtivas: number;
  isMinorApproved: boolean;
}
`
	if err := os.WriteFile(filepath.Join(dir, "payment.ts"), []byte(tsContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Python model
	pyContent := `
class Funcionario(models.Model):
    pis = models.CharField(max_length=11)
    data_nascimento: str
    email_verified_at: datetime
`
	if err := os.WriteFile(filepath.Join(dir, "models.py"), []byte(pyContent), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := Scan(dir, Options{MinRisk: RiskLow})
	if err != nil {
		t.Fatalf("inventory.Scan failed: %v", err)
	}

	if rep.Summary.FilesAnalyzed != 5 {
		t.Fatalf("expected 5 analyzed files, got %d", rep.Summary.FilesAnalyzed)
	}
	if rep.Summary.EntitiesCount != 5 {
		t.Fatalf("expected 5 mapped entities, got %d (%+v)", rep.Summary.EntitiesCount, rep.Entities)
	}
	if !rep.Summary.RIPDRecommended || rep.Summary.RIPDEntities != 2 {
		t.Fatalf("expected RIPD recommended for 2 entities (patients + Aluno), got %+v", rep.Summary)
	}

	// Verify negative filters excluded false positives
	for _, f := range rep.Fields {
		switch f.Field {
		case "user_id", "email_verified", "created_at", "targetUrl", "has_password", "apisAtivas", "isMinorApproved", "email_verified_at":
			t.Errorf("false positive field should have been filtered out: %+v", f)
		}
	}

	// Verify Markdown, JSON, and CSV formatters
	var mdBuf, jsonBuf, csvBuf bytes.Buffer
	if err := FormatMarkdown(&mdBuf, rep); err != nil {
		t.Fatalf("FormatMarkdown error: %v", err)
	}
	if !strings.Contains(mdBuf.String(), "ROPA (Art. 37 LGPD)") || !strings.Contains(mdBuf.String(), "Requer RIPD") {
		t.Errorf("unexpected Markdown ROPA output:\n%s", mdBuf.String())
	}

	if err := FormatJSON(&jsonBuf, rep); err != nil {
		t.Fatalf("FormatJSON error: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("FormatJSON produced invalid JSON: %v", err)
	}

	if err := FormatCSV(&csvBuf, rep); err != nil {
		t.Fatalf("FormatCSV error: %v", err)
	}
	if !strings.Contains(csvBuf.String(), "arquivo,linha,fonte,entidade") {
		t.Errorf("unexpected CSV header:\n%s", csvBuf.String())
	}

	// CSV formula injection guard (including leading space/newline)
	if got := safeCSVCell("=cmd|' /C calc'!A0"); !strings.HasPrefix(got, "'=") {
		t.Fatalf("CSV formula injection not neutralized: %q", got)
	}
	if got := safeCSVCell(" =1+1"); !strings.HasPrefix(got, "' ") {
		t.Fatalf("leading-space CSV formula injection not neutralized: %q", got)
	}
}

func TestInventoryV12BugHunterRegressions(t *testing.T) {
	dir := t.TempDir()

	// 1. Django models.CharField + class Meta before fields
	django := `
class Paciente(models.Model):
    class Meta:
        db_table = "pacientes"
    cpf = models.CharField(max_length=11)
    prontuario = models.TextField()
    email_opt_in = models.BooleanField(default=False)
`
	if err := os.WriteFile(filepath.Join(dir, "django_models.py"), []byte(django), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Prisma @@map + enum sensitive field
	prisma := `
model Usuario {
  raca Raca
  cpf  String
  @@map("usuarios")
}
`
	if err := os.WriteFile(filepath.Join(dir, "prisma_map.prisma"), []byte(prisma), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. SQL single-line CREATE TABLE + multi-line block comment
	sql := `
CREATE TABLE quick_users (id INT, cpf VARCHAR(11));
CREATE TABLE commented (
  /*
  prontuario TEXT,
  */
  telefone1 VARCHAR(20)
);
`
	if err := os.WriteFile(filepath.Join(dir, "edge.sql"), []byte(sql), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. TypeScript trailing comment with '(' + single-line type
	ts := `
export interface Cliente {
  cpf: string; // (somente numeros)
}
export type Login = { email: string; password: string };
`
	if err := os.WriteFile(filepath.Join(dir, "edge.ts"), []byte(ts), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := Scan(dir, Options{MinRisk: RiskLow})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	found := map[string]bool{}
	for _, f := range rep.Fields {
		found[f.Entity+"."+f.Field] = true
	}

	expected := []string{
		"Paciente.cpf",
		"Paciente.prontuario",
		"usuarios.raca",
		"usuarios.cpf",
		"quick_users.cpf",
		"commented.telefone1",
		"Cliente.cpf",
		"Login.email",
		"Login.password",
	}
	for _, want := range expected {
		if !found[want] {
			t.Errorf("missing expected inventory mapping %q; got: %+v", want, found)
		}
	}
	if found["commented.prontuario"] {
		t.Error("commented-out SQL column prontuario must NOT be mapped")
	}
	if found["Paciente.email_opt_in"] {
		t.Error("Django BooleanField email_opt_in must NOT be mapped")
	}
}

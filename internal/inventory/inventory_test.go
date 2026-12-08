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

func TestInventoryFrontendTrackersAndArt33(t *testing.T) {
	dir := t.TempDir()

	layout := `
import Script from "next/script";
export default function RootLayout() {
  return (
    <div className="gtm-container" id="gtm-wrapper">
      <Script src="https://www.googletagmanager.com/gtag/js?id=G-ABC1234567" />
      <Script src="https://static.cloudflareinsights.com/beacon.min.js" />
      <!-- Meta Pixel --><script src="https://connect.facebook.net/en_US/fbevents.js"></script>
      <!--
        <script src="https://static.hotjar.com/c/hotjar-123.js"></script>
      -->
      {/*
        fbq('init', '999')
      */}
      <Script src="https://widget.intercom.io/widget/abc" />
      <Script src="https://d335luupugsy2.cloudfront.net/js/loader-scripts/abc.js" />
    </div>
  );
}
`
	analytics := `
export function trackPage() {
  window.gtag("event", "page_view");
  window.gtag("config", "G-ABC1234567");
  const ok = true; // gtag("config", "G-COMMENTED")
  window.hj("event", "ignored"); // lgpd-lint:ignore
}
`
	if err := os.WriteFile(filepath.Join(dir, "layout.tsx"), []byte(layout), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "analytics.ts"), []byte(analytics), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := Scan(dir, Options{MinRisk: RiskLow})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	// Expected: GA4 (analytics.ts), GA4 (layout.tsx), Cloudflare (layout.tsx), Meta Pixel (layout.tsx), Intercom (layout.tsx), RD Station (layout.tsx) = 6
	// NOT expected: GTM (lowercase gtm-container), Hotjar (multi-line HTML comment + lgpd-lint:ignore)
	if rep.Summary.TrackersCount != 6 {
		t.Fatalf("expected 6 tracker entries, got %d: %+v", rep.Summary.TrackersCount, rep.Trackers)
	}
	// RD Station is domestic (internationalTransfer: false), the other 5 are international
	if rep.Summary.InternationalTransferCount != 5 {
		t.Fatalf("expected 5 international transfers, got %d", rep.Summary.InternationalTransferCount)
	}

	var md bytes.Buffer
	if err := FormatMarkdown(&md, rep); err != nil {
		t.Fatalf("FormatMarkdown failed: %v", err)
	}
	mdStr := md.String()
	for _, want := range []string{
		"## 2. Operadores Externos, Cookies e Transferência Internacional (Art. 33 LGPD)",
		"## 3. Checklist DPO",
		"Google Analytics (GA4 / gtag)",
		"Cloudflare Web Analytics",
		"Meta / Facebook Pixel",
		"Intercom",
		"RD Station",
		"**AVALIAR**",
	} {
		if !strings.Contains(mdStr, want) {
			t.Errorf("markdown report missing %q", want)
		}
	}

	var csvBuf bytes.Buffer
	if err := FormatCSV(&csvBuf, rep); err != nil {
		t.Fatalf("FormatCSV failed: %v", err)
	}
	if !strings.Contains(csvBuf.String(), "Frontend/Tracker") {
		t.Errorf("CSV output missing Frontend/Tracker rows: %s", csvBuf.String())
	}
	// High-risk trackers (e.g. Meta Pixel) must emit "avaliar" in CSV requer_ripd to match Markdown
	if !strings.Contains(csvBuf.String(), "Meta / Facebook Pixel,Publicidade & Perfilamento,Transferencia Internacional,Operador Externo / Tracker,\"LGPD Art. 7º, I, Art. 20 e Art. 33\",alto,avaliar,") {
		t.Errorf("expected CSV requer_ripd=avaliar for high-risk Meta Pixel tracker, got:\n%s", csvBuf.String())
	}
}

func TestInventoryAuditRegressions(t *testing.T) {
	dir := t.TempDir()

	// 1. TypeScript: class method-body object literals skipped; declare/static/override captured
	tsCode := `
export class ErrorMessages {
  getMessages() {
    return {
      cpf: "CPF inválido",
      password: "Senha muito curta",
    };
  }
}

export class UserEntity {
  declare senha: string;
  static cpf: string;
  override email: string;
}
`
	if err := os.WriteFile(filepath.Join(dir, "ts_audit.ts"), []byte(tsCode), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. SQL: CTAS reset, opening-line column, ALTER TABLE ADD COLUMN, DEFAULT '/*', multi-line table ignore, multi-RIPD triggers
	sqlCode := `
CREATE TABLE temp_backup AS SELECT * FROM logs;
CREATE TABLE patients (cpf VARCHAR(11),
  cns VARCHAR(15),
  menor_idade BOOLEAN,
  status VARCHAR(20) DEFAULT '/*',
  password_attempts INT,
  password_policy VARCHAR(50),
  azure_rg VARCHAR(50),
  email_subject VARCHAR(255),
  facial_template BYTEA
);
CREATE TABLE ignored_table ( -- lgpd-lint:ignore
  cpf VARCHAR(11)
);
ALTER TABLE patients ADD COLUMN telefone VARCHAR(20);
ALTER TABLE patients
  ADD COLUMN email VARCHAR(255);
`
	if err := os.WriteFile(filepath.Join(dir, "sql_audit.sql"), []byte(sqlCode), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Python: assigned raw triple-quote string, class lgpd-lint:ignore, direct CharField import, multi-line Column(Boolean)
	pyCode := `
from django.db.models import CharField

class DocstringModel(models.Model):
    help = r"""
    Some multi-line help text
    """
    cpf = CharField(max_length=11)

class IgnoredUser(models.Model): # lgpd-lint:ignore
    cpf = models.CharField(max_length=11)

class MultiLineSQLA(Base):
    cns = Column(
        String(15)
    )
    email_opt_in = Column(
        Boolean
    )
`
	if err := os.WriteFile(filepath.Join(dir, "py_audit.py"), []byte(pyCode), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Prisma: inline // comment mentioning @relation must NOT drop the field
	prismaCode := `
model Account {
  cpf String // no @relation here
}
`
	if err := os.WriteFile(filepath.Join(dir, "prisma_audit.prisma"), []byte(prismaCode), 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Trackers: '<!--' in .ts must not blind file; JSX apostrophe + {/* */} in .tsx; @next/third-parties/google narrowed; cloud.umami.is & regional HubSpot
	blindedTS := `
const start = '<!--';
window.gtag('config', 'G-TEST123456');
window.fbq('init', '12345');
`
	if err := os.WriteFile(filepath.Join(dir, "blinded.ts"), []byte(blindedTS), 0o600); err != nil {
		t.Fatal(err)
	}
	jsxTrackers := `
import { YouTubeEmbed } from "@next/third-parties/google";
export function Page() {
  return (
    <div>
      <p>Don't track</p> {/* fbq('init', '123') */}
      <script src="https://cloud.umami.is/script.js"></script>
      <script src="https://js-eu1.hs-scripts.com/12345.js"></script>
    </div>
  );
}
`
	if err := os.WriteFile(filepath.Join(dir, "trackers_audit.tsx"), []byte(jsxTrackers), 0o600); err != nil {
		t.Fatal(err)
	}
	nextGA := `import { GoogleAnalytics } from "@next/third-parties/google";`
	if err := os.WriteFile(filepath.Join(dir, "next_ga.tsx"), []byte(nextGA), 0o600); err != nil {
		t.Fatal(err)
	}

	// 6. Test directories (__tests__, __mocks__, testdata) must be skipped by default
	for _, rel := range []string{"__tests__/u.ts", "__mocks__/m.ts", "testdata/t.sql"} {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("CREATE TABLE t (cpf VARCHAR(11));\nexport interface U { cpf: string; }\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := Scan(dir, Options{MinRisk: RiskLow})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	found := map[string]bool{}
	for _, f := range rep.Fields {
		found[f.Entity+"."+f.Field] = true
	}

	mustHave := []string{
		"UserEntity.senha",
		"UserEntity.cpf",
		"UserEntity.email",
		"patients.cpf",
		"patients.cns",
		"patients.menor_idade",
		"patients.facial_template",
		"patients.telefone",
		"patients.email",
		"DocstringModel.cpf",
		"MultiLineSQLA.cns",
		"Account.cpf",
	}
	for _, k := range mustHave {
		if !found[k] {
			t.Errorf("missing expected field %q; got: %+v", k, found)
		}
	}

	mustNotHave := []string{
		"ErrorMessages.cpf",
		"ErrorMessages.password",
		"temp_backup.cpf",
		"temp_backup.cns",
		"ignored_table.cpf",
		"patients.password_attempts",
		"patients.password_policy",
		"patients.azure_rg",
		"patients.email_subject",
		"IgnoredUser.cpf",
		"MultiLineSQLA.email_opt_in",
		"t.cpf",
		"U.cpf",
	}
	for _, k := range mustNotHave {
		if found[k] {
			t.Errorf("unexpected false-positive or ignored field %q", k)
		}
	}

	// Verify EntitySummary.RIPDReason combines all unique RIPD triggers (Health + Biometrics + Minor)
	for _, e := range rep.Entities {
		if e.Entity == "patients" {
			if !strings.Contains(e.RIPDReason, "Saúde") || !strings.Contains(e.RIPDReason, "Menor de Idade") || !strings.Contains(e.RIPDReason, "Biometria/Genética") {
				t.Errorf("expected combined RIPDReason for patients, got %q", e.RIPDReason)
			}
		}
	}

	// Verify trackers
	trackerSet := map[string]bool{}
	for _, tr := range rep.Trackers {
		trackerSet[tr.File+"::"+tr.Provider] = true
	}
	for _, want := range []string{
		"blinded.ts::Google Analytics (GA4 / gtag)",
		"blinded.ts::Meta / Facebook Pixel",
		"trackers_audit.tsx::Umami Analytics",
		"trackers_audit.tsx::HubSpot",
		"next_ga.tsx::Google Analytics (GA4 / gtag)",
	} {
		if !trackerSet[want] {
			t.Errorf("missing expected tracker %q; got %+v", want, trackerSet)
		}
	}
	for _, forbid := range []string{
		"trackers_audit.tsx::Meta / Facebook Pixel",
		"trackers_audit.tsx::Google Analytics (GA4 / gtag)",
	} {
		if trackerSet[forbid] {
			t.Errorf("unexpected false-positive tracker %q", forbid)
		}
	}
}

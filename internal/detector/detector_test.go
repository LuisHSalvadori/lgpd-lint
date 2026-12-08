package detector

import (
	"strings"
	"testing"
)

func TestIsValidCPF(t *testing.T) {
	valid := []string{
		"52998224725",
		"529.982.247-25",
		"11144477735",
		"111.444.777-35",
	}
	for _, v := range valid {
		if !IsValidCPF(v) {
			t.Errorf("expected CPF %q to be valid", v)
		}
	}

	invalid := []string{
		"111.111.111-11",
		"00000000000",
		"123.456.789-00",
		"529.982.247-26",
		"12345",
	}
	for _, v := range invalid {
		if IsValidCPF(v) {
			t.Errorf("expected CPF %q to be invalid", v)
		}
	}
}

func TestIsValidCNPJ(t *testing.T) {
	valid := []string{
		"11.222.333/0001-81",
		"11222333000181",
		"04.252.011/0001-10",
	}
	for _, v := range valid {
		if !IsValidCNPJ(v) {
			t.Errorf("expected CNPJ %q to be valid", v)
		}
	}

	invalid := []string{
		"00.000.000/0000-00",
		"11.222.333/0001-82",
		"12345678901234",
	}
	for _, v := range invalid {
		if IsValidCNPJ(v) {
			t.Errorf("expected CNPJ %q to be invalid", v)
		}
	}
}

func TestIsValidLuhn(t *testing.T) {
	// Standard Visa test card number (passes Luhn)
	if !IsValidLuhn("4532 0151 1283 0366") {
		t.Error("expected test card to pass Luhn")
	}
	if IsValidLuhn("4532 0151 1283 0367") {
		t.Error("expected altered card to fail Luhn")
	}
	if IsValidLuhn("4444444444444444") {
		t.Error("expected repeated digits to fail")
	}
}

func TestFindEmails(t *testing.T) {
	if got := FindEmails("contato: maria.silva@gmail.com"); len(got) != 1 {
		t.Fatalf("expected 1 email, got %d", len(got))
	}
	if got := FindEmails("docs: user@example.com e noreply@empresa.com.br"); len(got) != 0 {
		t.Fatalf("expected placeholder/noreply emails to be ignored, got %d", len(got))
	}
	// Functional/institutional & DPO mailboxes on corporate domains (Art. 5º I / Art. 41 § 1º) must be ignored by FindEmails
	roleLine := "contato@site.com.br dpo@empresa.com.br privacidade@org.br suporte@app.io security@domain.dev sac@loja.com.br"
	if got := FindEmails(roleLine); len(got) != 0 {
		t.Fatalf("expected institutional/DPO role emails to be ignored, got %+v", got)
	}
	// Consumer freemail and +subaddress personal emails must STILL be detected by FindEmails
	if got := FindEmails("contato.joao@empresa.com.br dev@gmail.com dpo+maria.silva@empresa.com.br"); len(got) != 3 {
		t.Fatalf("expected 3 personal emails (named/freemail/subaddress), got %d: %+v", len(got), got)
	}
	// FindAllEmails (used by lgpd-lint mask) must STILL match corporate role emails so dumps are redacted
	if got := FindAllEmails("contato@site.com.br vendas@cliente.com.br user@example.com"); len(got) != 2 {
		t.Fatalf("expected FindAllEmails to match 2 real emails (skipping only example.com), got %d: %+v", len(got), got)
	}
}

func TestFindBRPhones(t *testing.T) {
	if got := FindBRPhones("ligar para (11) 98765-4321"); len(got) != 1 {
		t.Fatalf("expected 1 BR phone, got %d", len(got))
	}
	if got := FindBRPhones("+55 21 99887-7665"); len(got) != 1 {
		t.Fatalf("expected 1 BR phone with +55, got %d", len(got))
	}
	// Dummy placeholder phones and placeholder attributes must be ignored
	if got := FindBRPhones(`placeholder="(48) 99999-8888" e exemplo (11) 3333-3333`); len(got) != 0 {
		t.Fatalf("expected placeholder phones to be ignored, got %+v", got)
	}
}

func TestFindSensitiveLogs(t *testing.T) {
	if got := FindSensitiveLogs(`console.log("CPF do usuario:", user.cpf)`); len(got) != 1 {
		t.Fatalf("expected 1 sensitive log finding, got %d", len(got))
	}
	if got := FindSensitiveLogs(`// console.log(user.cpf)`); len(got) != 0 {
		t.Fatalf("expected commented log to be ignored, got %d", len(got))
	}
	if got := FindSensitiveLogs(`console.log("Servidor iniciado na porta 8080")`); len(got) != 0 {
		t.Fatalf("expected benign log to be ignored, got %d", len(got))
	}
	// Template literal with static prose "Senha incorreta" interpolating only ip must NOT trigger
	if got := FindSensitiveLogs("console.log(`Senha incorreta para ${ip}`)"); len(got) != 0 {
		t.Fatalf("expected template literal prose without sensitive var to be ignored, got %+v", got)
	}
	// Template literal interpolating actual sensitive var MUST still trigger
	if got := FindSensitiveLogs("console.log(`Login falhou para ${user.senha}`)"); len(got) != 1 {
		t.Fatalf("expected template literal interpolating user.senha to trigger, got %d", len(got))
	}
	// Logging token expiration metadata (never the token value) must NOT trigger
	if got := FindSensitiveLogs(`console.log("Renovado:", { token_expires: exp, tokenExpiry: d, tokenTTL: 3600 })`); len(got) != 0 {
		t.Fatalf("expected token expiration metadata to be ignored, got %+v", got)
	}
}

func TestScanLineIgnoreDirective(t *testing.T) {
	line := `cpf := "529.982.247-25" // lgpd-lint:ignore`
	if got := ScanLine("main.go", 1, line, DefaultOptions()); len(got) != 0 {
		t.Fatalf("expected line with lgpd-lint:ignore to yield 0 findings, got %d", len(got))
	}
}

func TestAdjacentCPFsInCSV(t *testing.T) {
	line := "52998224725,11144477735"
	got := FindCPFs(line)
	if len(got) != 2 {
		t.Fatalf("expected 2 adjacent CPFs in CSV, got %d: %+v", len(got), got)
	}
}

func TestSensitiveLogWithNestedParens(t *testing.T) {
	line := `console.log(formatDate(now), user.cpf)`
	got := FindSensitiveLogs(line)
	if len(got) != 1 {
		t.Fatalf("expected 1 sensitive log finding with nested parens, got %d", len(got))
	}
}

func TestMultiLineLogTracker(t *testing.T) {
	lines := []string{
		`console.log(`,
		`  "usuario logado:",`,
		`  user.cpf`,
		`)`,
		`const cpf = "nao-e-log"`,
	}
	var lt LogTracker
	var total int
	for _, l := range lines {
		total += len(lt.ScanLine(l))
	}
	if total != 1 {
		t.Fatalf("expected 1 multi-line log finding, got %d", total)
	}
}

func TestCNHDetection(t *testing.T) {
	// 12345678900 -> sum1 = 1*9+2*8+3*7+4*6+5*5+6*4+7*3+8*2+9*1 = 165 -> 165%11=0; sum2 = 1*1+...+9*9=285 -> 285%11=10 -> dv2=0
	if !IsValidCNH("12345678900") {
		t.Fatal("expected 12345678900 to be a valid CNH")
	}
	if IsValidCNH("12345678999") {
		t.Fatal("expected 12345678999 to be invalid CNH")
	}
	if got := FindCNHs("cnh: 12345678900"); len(got) != 1 {
		t.Fatalf("expected 1 CNH in context, got %d", len(got))
	}
	if got := FindCNHs("pedido: 12345678900"); len(got) != 0 {
		t.Fatalf("expected 0 CNH without context, got %d", len(got))
	}
}

func TestPixAndBRGatewayTokens(t *testing.T) {
	emv := "00020126580014br.gov.bcb.pix0136123e4567-e89b-12d3-a456-4266141740005204000053039865802BR"
	if got := FindPix(emv); len(got) < 1 {
		t.Fatalf("expected Pix EMV finding, got %d", len(got))
	}
	if got := FindPix(`chave_pix = "123e4567-e89b-12d3-a456-426614174000"`); len(got) != 1 {
		t.Fatalf("expected 1 Pix EVP UUID finding, got %d", len(got))
	}
	if got := FindPix(`request_id = "123e4567-e89b-12d3-a456-426614174000"`); len(got) != 0 {
		t.Fatalf("expected 0 Pix findings for non-Pix UUID, got %d", len(got))
	}

	mp := "APP_USR-1234567890123456-010203-abcdef1234567890abcdef1234567890-123456789"
	asaas := "$aact_YTU5YTE0M2M2N2I4MTliNzk0YTI5N2U5MzdjNWZmNDQ6OjAwMDAwMDAw"
	pagarme := "sk_live_AbCdEf1234567890XyZ"
	for _, tok := range []string{mp, asaas, pagarme} {
		if got := FindBRGatewayTokens("KEY=" + tok); len(got) != 1 {
			t.Fatalf("expected 1 gateway token finding for %s, got %d", tok[:8], len(got))
		}
	}
}

func TestRegressionAuditFindings(t *testing.T) {
	// 1. PT-BR words containing "rg" or "pis" must NOT trigger LGPD006
	if got := FindSensitiveLogs(`console.log("órgão emissor e lápis")`); len(got) != 0 {
		t.Fatalf("PT-BR words órgão/lápis falsely triggered LGPD006: %+v", got)
	}

	// 2. LGPD006 must redact literal PII inside quoted strings
	f := ScanLine("app.js", 1, `console.log("529.982.247-25", user.cpf)`, DefaultOptions())
	for _, finding := range f {
		if finding.RuleID == "LGPD006" && strings.Contains(finding.Match, "529.982.247-25") {
			t.Fatalf("LGPD006 leaked raw PII in preview: %s", finding.Match)
		}
	}

	// 3. lgpd-lint:ignore on closing paren of multi-line log must not desync LogTracker
	var lt LogTracker
	_ = ScanLineWithTracker("a.js", 1, `console.log(`, DefaultOptions(), &lt)
	_ = ScanLineWithTracker("a.js", 2, `  user.cpf // lgpd-lint:ignore`, DefaultOptions(), &lt)
	_ = ScanLineWithTracker("a.js", 3, `) // lgpd-lint:ignore`, DefaultOptions(), &lt)
	if got := ScanLineWithTracker("a.js", 4, `const x = user.password;`, DefaultOptions(), &lt); len(got) != 0 {
		t.Fatalf("LogTracker desynced after ignored closing paren: %+v", got)
	}

	// 4. Unformatted valid CNPJ that passes Luhn must NOT be classified as Credit Card
	if got := FindCreditCards("30000000000152"); len(got) != 0 {
		t.Fatalf("valid CNPJ misclassified as credit card: %+v", got)
	}

	// 5. ISO timestamp must NOT match Credit Card
	if got := FindCreditCards("2026-01-02 15-30-42"); len(got) != 0 {
		t.Fatalf("timestamp misclassified as credit card: %+v", got)
	}

	// 6. UUID must NOT match Brazilian phone
	if got := FindBRPhones(`id = "f1198765-4321-4abc-8def-1234567890ab"`); len(got) != 0 {
		t.Fatalf("UUID falsely matched as BR phone: %+v", got)
	}

	// 7. Uppercase BR.GOV.BCB.PIX must match and NOT swallow trailing whitespace/fields
	pixLine := "pix=00020126580014BR.GOV.BCB.PIX0136123e4567890123 user=admin"
	pixMatches := FindPix(pixLine)
	if len(pixMatches) != 1 || strings.Contains(pixMatches[0].Value, "user") {
		t.Fatalf("unexpected Pix match: %+v", pixMatches)
	}

	// 8. RedactPreview must preserve valid UTF-8 on multi-byte runes
	if prev := RedactPreview("ação"); prev != "****" {
		t.Fatalf("expected **** for 4-rune UTF-8 string, got %q", prev)
	}

	// 9. Rune-based Column calculation on lines with accents
	accentFindings := ScanLine("a.csv", 1, "João,529.982.247-25", DefaultOptions())
	if len(accentFindings) != 1 || accentFindings[0].Column != 6 {
		t.Fatalf("expected rune column 6, got %+v", accentFindings)
	}
}

package detector

import "testing"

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
}

func TestFindBRPhones(t *testing.T) {
	if got := FindBRPhones("ligar para (11) 98765-4321"); len(got) != 1 {
		t.Fatalf("expected 1 BR phone, got %d", len(got))
	}
	if got := FindBRPhones("+55 21 99887-7665"); len(got) != 1 {
		t.Fatalf("expected 1 BR phone with +55, got %d", len(got))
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

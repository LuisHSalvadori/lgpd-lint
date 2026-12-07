package detector

import (
	"strings"
	"testing"
)

func TestAlphanumericCNPJ2026(t *testing.T) {
	// Official Receita Federal IN 2.229/2024 example
	if !IsValidCNPJ("12.ABC.345/01DE-35") {
		t.Fatal("expected official 2026 alphanumeric CNPJ 12.ABC.345/01DE-35 to be valid")
	}
	if IsValidCNPJ("12.ABC.345/01DE-36") {
		t.Fatal("expected altered alphanumeric CNPJ to be invalid")
	}
	if got := FindCNPJs(`empresa = "12.ABC.345/01DE-35"`); len(got) != 1 {
		t.Fatalf("expected 1 formatted alphanumeric CNPJ match, got %d", len(got))
	}
	if got := FindCNPJs(`cnpj = "12ABC34501DE35"`); len(got) != 1 {
		t.Fatalf("expected 1 raw alphanumeric CNPJ match in context, got %d", len(got))
	}
	if got := FindCNPJs(`hash = "12ABC34501DE35"`); len(got) != 0 {
		t.Fatalf("expected 0 matches for raw alphanumeric string without CNPJ context, got %d", len(got))
	}
}

func TestCNSDetection(t *testing.T) {
	// Provisional CNS (starts with 7): 700000000000001 -> 7*15 + 1*1 = 106 (not %11);
	// 700000000000005 -> 7*15 + 5*1 = 110 -> 110 % 11 == 0!
	validProvisional := "700 0000 0000 0005"
	if !IsValidCNS(validProvisional) {
		t.Fatalf("expected %s to be valid CNS", validProvisional)
	}
	// Definitive CNS (starts with 1, positions 11..13 = 000):
	// 100000000000007 -> 1*15 + 7*1 = 22 -> 22 % 11 == 0!
	if !IsValidCNS("100000000000007") {
		t.Fatal("expected definitive CNS 100000000000007 to be valid")
	}
	// Definitive CNS without 000/001 in positions 11..13 must be rejected
	if IsValidCNS("100000000002009") {
		t.Fatal("expected definitive CNS with invalid middle digits to fail")
	}
	if got := FindCNS("paciente cns: 100000000000007"); len(got) != 1 {
		t.Fatalf("expected 1 CNS in context, got %d", len(got))
	}
	if got := FindCNS("timestamp: 100000000000007"); len(got) != 0 {
		t.Fatalf("expected 0 raw CNS without context, got %d", len(got))
	}
}

func TestPISDetection(t *testing.T) {
	if !IsValidPIS("120.76114.62-0") {
		t.Fatal("expected 120.76114.62-0 to be valid PIS")
	}
	if IsValidPIS("120.76114.62-1") {
		t.Fatal("expected 120.76114.62-1 to be invalid PIS")
	}
	if got := FindPIS("colaborador: 120.76114.62-0"); len(got) != 1 {
		t.Fatalf("expected 1 formatted PIS match, got %d", len(got))
	}
	if got := FindPIS("pis: 12076114620"); len(got) != 1 {
		t.Fatalf("expected 1 raw PIS match in context, got %d", len(got))
	}
	if got := FindPIS("pedido: 12076114620"); len(got) != 0 {
		t.Fatalf("expected 0 raw PIS without context, got %d", len(got))
	}
}

func TestVoterIDDetection(t *testing.T) {
	if !IsValidVoterID("0408 0668 0159") {
		t.Fatal("expected 0408 0668 0159 to be valid Título de Eleitor")
	}
	if IsValidVoterID("0408 0668 9959") {
		t.Fatal("expected invalid UF 99 to fail Título de Eleitor")
	}
	if got := FindVoterIDs("titulo_eleitor: 040806680159"); len(got) != 1 {
		t.Fatalf("expected 1 voter ID match in context, got %d", len(got))
	}
	if got := FindVoterIDs("ean12: 040806680159"); len(got) != 0 {
		t.Fatalf("expected 0 raw voter ID without context, got %d", len(got))
	}
}

func TestBankAccountAndIBAN(t *testing.T) {
	// Official Banco Central do Brasil IBAN example
	if !IsValidBrazilianIBAN("BR9700360305000010009795493P1") {
		t.Fatal("expected official Brazilian IBAN to be valid")
	}
	if IsValidBrazilianIBAN("BR9700360305000010009795493P2") {
		t.Fatal("expected altered Brazilian IBAN to be invalid")
	}
	if got := FindBankAccounts("iban=BR9700360305000010009795493P1"); len(got) != 1 {
		t.Fatalf("expected 1 IBAN match, got %d", len(got))
	}
	if got := FindBankAccounts("banco: Itaú, agencia: 1234, conta: 56789-0"); len(got) != 1 {
		t.Fatalf("expected 1 bank agency+account match, got %d", len(got))
	}
	// Agency alone without account must NOT trigger
	if got := FindBankAccounts("agencia: 1234"); len(got) != 0 {
		t.Fatalf("expected 0 matches for agency alone, got %d", len(got))
	}
}

func TestExpandedPaymentAndMessagingTokens(t *testing.T) {
	// Construct synthetic test tokens via concatenation so GitHub Push Protection
	// never mistakes unit-test fixtures for real live credentials.
	paymentSamples := []struct {
		line     string
		provider string
	}{
		{"STRIPE_KEY=" + "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz1234", "Stripe"},
		{"STRIPE_RK=" + "rk_" + "live_" + "AbCdEfGhIjKlMnOpQrStUvWxYz12", "Stripe"},
		{"STRIPE_WH=" + "whsec" + "_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890", "Stripe"},
		{"ABACATE=" + "abc_" + "prod_" + "AbCdEfGhIjKlMnOpQrSt1234", "AbacatePay"},
		{"EFI=" + "Client_" + "Secret_" + "0123456789abcdef0123456789abcdef01234567", "Efí"},
		{"SQ=" + "sq0atp" + "-" + "AbCdEfGhIjKlMnOpQrStUvWx", "Square"},
		{"BT=" + "access_token$" + "production$" + "0123456789abcdef$" + "0123456789abcdef0123456789abcdef", "Braintree"},
		{"PAYPAL_CLIENT_SECRET=EK9xLmNpQrStUvWxYz0123456789AbCd", "PayPal"},
		{"NUPAY_MERCHANT_TOKEN=Nu9xLmNpQrStUvWxYz0123456789AbCd", "NuPay"},
		{"PAGBANK_TOKEN=PB9xLmNpQrStUvWxYz0123456789AbCdEf", "PagBank"},
		{"OPENPIX_APP_ID=Q2xpZW50X0lkX1NhbXBsZTk4NzY1NDMyMQ==", "OpenPix"},
	}
	for _, s := range paymentSamples {
		got := FindPaymentGatewayTokens(s.line)
		if len(got) != 1 || !strings.Contains(got[0].Note, s.provider) {
			t.Errorf("line %q: expected provider containing %q, got %+v", s.line, s.provider, got)
		}
	}

	// Placeholder must be ignored
	if got := FindPaymentGatewayTokens("PAYPAL_CLIENT_SECRET=your_secret_placeholder_here_123"); len(got) != 0 {
		t.Fatalf("expected placeholder secret to be ignored, got %+v", got)
	}

	messagingSamples := []string{
		"WA=" + "EAA" + strings.Repeat("Ab12Cd34Ef", 9),
		"URL=https://api.z-api.io/instances/3B9F123456/token/9A8B7C6D5E4F3A2B",
		"SG=" + "SG" + "." + "AbCdEfGhIjKlMnOpQrStUv" + "." + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfG",
		"RESEND=" + "re_" + "AbCdEfGhIjKlMnOpQrStUvWxYz12",
		"TWILIO=" + "SK" + "0123456789abcdef0123456789abcdef",
		"TG=" + "123456789" + ":" + "AAAbCdEfGhIjKlMnOpQrStUvWxYz0123456",
		"EVOLUTION_API_KEY=Ev9xLmNpQrStUvWxYz0123456789AbCd",
	}
	for _, line := range messagingSamples {
		if got := FindMessagingTokens(line); len(got) != 1 {
			t.Errorf("expected 1 messaging token for %q, got %+v", line[:20], got)
		}
	}

	// PEM private key header
	if got := FindPrivateKeyHeaders("-----BEGIN RSA PRIVATE KEY-----"); len(got) != 1 {
		t.Fatalf("expected 1 PEM private key finding, got %d", len(got))
	}

	// Card IIN refinement: EAN-13 starting with 2000 must NOT match as credit card
	if IsValidLuhn("2000000000006") {
		t.Fatal("expected EAN-13 barcode starting with 2000 to be rejected by IIN check")
	}
}

func TestV11BugHunterRegressions(t *testing.T) {
	// 1. Lowercase alphanumeric CNPJ & lowercase/spaced IBAN
	if got := FindCNPJs(`empresa = "12.abc.345/01de-35"`); len(got) != 1 {
		t.Fatalf("expected lowercase alphanumeric CNPJ to match, got %d", len(got))
	}
	if got := FindBankAccounts("iban=br9700360305000010009795493p1"); len(got) != 1 {
		t.Fatalf("expected lowercase IBAN to match, got %d", len(got))
	}
	if got := FindBankAccounts("iban=BR97 0036 0305 0000 1000 9795 493P 1"); len(got) != 1 {
		t.Fatalf("expected spaced IBAN to match, got %d", len(got))
	}
	if IsValidBrazilianIBAN("BR0000360305000010009795493P1") {
		t.Fatal("expected illegal IBAN check digit 00 to be rejected")
	}

	// 2. JSON-quoted keys for context tokens & bank accounts
	if got := FindPaymentGatewayTokens(`{"PAYPAL_CLIENT_SECRET": "EK9xLmNpQrStUvWxYz0123456789AbCd"}`); len(got) != 1 {
		t.Fatalf("expected JSON-quoted PayPal secret to match, got %d", len(got))
	}
	if got := FindMessagingTokens(`{"EVOLUTION_API_KEY": "Ev9xLmNpQrStUvWxYz0123456789AbCd"}`); len(got) != 1 {
		t.Fatalf("expected JSON-quoted Evolution API key to match, got %d", len(got))
	}
	if got := FindBankAccounts(`{"agencia": "1234", "conta": "56789-0"}`); len(got) != 1 {
		t.Fatalf("expected JSON-quoted bank agency+account to match, got %d", len(got))
	}

	// 3. Bank account co-occurrence must NOT suppress intervening CPF/Email
	findings := ScanLine("x.json", 1, "agencia: 1234, cpf: 529.982.247-25, email: maria@gmail.com, conta: 56789-0", DefaultOptions())
	hasCPF, hasEmail, hasBank := false, false, false
	for _, f := range findings {
		switch f.RuleID {
		case "LGPD001":
			hasCPF = true
		case "LGPD004":
			hasEmail = true
		case "LGPD013":
			hasBank = true
		}
	}
	if !hasCPF || !hasEmail || !hasBank {
		t.Fatalf("expected CPF+Email+Bank all reported, got %+v", findings)
	}

	// 4. Resend snake_case variable name must NOT match
	if got := FindMessagingTokens("const re_something_very_long_variable_name = true;"); len(got) != 0 {
		t.Fatalf("expected snake_case var not to match Resend, got %+v", got)
	}

	// 5. Trailing '-' or '=' in SendGrid/Telegram/Adyen tokens
	sgDash := "SG=" + "SG" + "." + "AbCdEfGhIjKlMnOpQrStUv" + "." + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEf-"
	if got := FindMessagingTokens(sgDash); len(got) != 1 {
		t.Fatalf("expected SendGrid token ending in '-' to match, got %d", len(got))
	}
	if got := FindPaymentGatewayTokens("ADYEN=AQE" + strings.Repeat("aB3", 20) + "=="); len(got) != 1 {
		t.Fatalf("expected Adyen token ending in '==' to match, got %d", len(got))
	}

	// 6. Card followed by CVV must still match valid 16-digit card
	if got := FindCreditCards("card: 4532 0151 1283 0366 123"); len(got) != 1 {
		t.Fatalf("expected card followed by CVV to match, got %d", len(got))
	}

	// 7. Strict DATASUS CNS check rejects invalid "001" mid when base dv != 10
	if IsValidCNS("100000000000015") {
		t.Fatal("expected invalid definitive CNS with 001 mid to fail")
	}

	// 8. Local PIS context must NOT steal an unformatted CPF later on the same line
	pisCpf := ScanLine("a.csv", 1, "pis=12076114620 cpf=52998224130", DefaultOptions())
	pisCount, cpfCount := 0, 0
	for _, f := range pisCpf {
		if f.RuleID == "LGPD011" {
			pisCount++
		}
		if f.RuleID == "LGPD001" {
			cpfCount++
		}
	}
	if pisCount != 1 || cpfCount != 1 {
		t.Fatalf("expected 1 PIS + 1 CPF, got pis=%d cpf=%d (%+v)", pisCount, cpfCount, pisCpf)
	}

	// 9. Numeric CNPJ inside hex hash must NOT match
	if got := FindCNPJs("hash=a11222333000181b"); len(got) != 0 {
		t.Fatalf("expected hex hash not to match CNPJ, got %+v", got)
	}

	// 10. Low-variety placeholder high-precision token rejected
	dummyWhsec := "STRIPE_WH=" + "whsec" + "_" + strings.Repeat("x", 32)
	if got := FindPaymentGatewayTokens(dummyWhsec); len(got) != 0 {
		t.Fatalf("expected xxxxx placeholder whsec to be ignored, got %+v", got)
	}
}

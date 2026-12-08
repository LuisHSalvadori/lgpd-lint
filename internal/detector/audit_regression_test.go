package detector

import (
	"strings"
	"testing"
)

func TestAuditC1ZeroPIISnippetRedaction(t *testing.T) {
	stripeTok := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz1234"
	card := "4532 0151 1283 0366"

	// 1. Multi-line JS template literal closing line (odd backtick) with card + live API token
	var lt LogTracker
	lines := []string{
		`console.log(`,
		"  `Customer header",
		"   ${user.cpf} card " + card + " token " + stripeTok + "`",
		`);`,
	}
	var findings []Finding
	for i, l := range lines {
		findings = append(findings, ScanLineWithTracker("app.js", i+1, l, DefaultOptions(), &lt)...)
	}
	sawLog := false
	for _, f := range findings {
		if f.RuleID == "LGPD006" {
			sawLog = true
			if strings.Contains(f.Match, "4532") || strings.Contains(f.Match, "0366") || strings.Contains(f.Match, "sk_live_") {
				t.Fatalf("C1 regression: LGPD006 leaked raw card/token in Match: %q", f.Match)
			}
		}
	}
	if !sawLog {
		t.Fatalf("expected LGPD006 finding on interpolated ${user.cpf}, got %+v", findings)
	}

	// 2. Unquoted / middle-line snippets with card, CNS, phone, IBAN, Pix, and API tokens
	pix := "00020126580014br.gov.bcb.pix0136123e4567-e89b-12d3-a456-4266141740005204000053039865802BR5913JOAO DA SILVA6009SAO PAULO62070503***6304ABCD"
	rawSnippet := "${user.cpf} card " + card + " cns 700 0000 0000 0005 tel (11) 98765-4321 iban BR9700360305000010009795493P1 pix " + pix + " tok " + stripeTok
	redacted := RedactSinkSnippet(rawSnippet)
	for _, leak := range []string{"4532", "0366", "700 0000", "98765-4321", "BR970036", "JOAO DA SILVA", "SAO PAULO", "sk_live_"} {
		if strings.Contains(redacted, leak) {
			t.Errorf("RedactSinkSnippet leaked %q in %q", leak, redacted)
		}
	}

	// 3. Unmatched opening backtick and unmatched double quote
	openBacktick := "console.log(`secret " + stripeTok + " " + card
	if r := RedactLogSnippet(openBacktick); strings.Contains(r, "sk_live_") || strings.Contains(r, "4532") {
		t.Errorf("unmatched opening backtick leaked raw secret: %q", r)
	}
	closeQuote := "529.982.247-25 " + stripeTok + `");`
	if r := RedactSinkSnippet(closeQuote); strings.Contains(r, "529.982.247-25") || strings.Contains(r, "sk_live_") {
		t.Errorf("unmatched closing quote leaked raw secret: %q", r)
	}
}

func TestAuditH6FullPixEMVWithSpacesAndDynamicURL(t *testing.T) {
	fullPix := "pix=00020126580014br.gov.bcb.pix0136123e4567-e89b-12d3-a456-4266141740005204000053039865802BR5913JOAO DA SILVA6009SAO PAULO62070503***6304ABCD user=admin"
	got := FindPix(fullPix)
	if len(got) != 1 {
		t.Fatalf("expected 1 full Pix EMV match, got %+v", got)
	}
	if !strings.HasSuffix(got[0].Value, "6304ABCD") || !strings.Contains(got[0].Value, "JOAO DA SILVA") || !strings.Contains(got[0].Value, "SAO PAULO") {
		t.Errorf("expected full Pix EMV payload through 6304ABCD, got %q", got[0].Value)
	}
	if strings.Contains(got[0].Value, "user=admin") {
		t.Errorf("Pix EMV match swallowed trailing text: %q", got[0].Value)
	}

	dynPix := `{"qr":"00020126830014br.gov.bcb.pix2561pix.example.com/qr/v2/cobv/abc?x=1&y=25204000053039865802BR5912LOJA EXEMPLO6008CURITIBA62070503***63041A2B"}`
	gotDyn := FindPix(dynPix)
	if len(gotDyn) != 1 || !strings.HasSuffix(gotDyn[0].Value, "63041A2B") {
		t.Fatalf("expected full dynamic Pix EMV match through 63041A2B, got %+v", gotDyn)
	}
}

func TestAuditH7M9L7LogsAndSinks(t *testing.T) {
	// 1. JS private field this.#cpf must NOT treat # as a comment and must NOT desync LogTracker
	var lt LogTracker
	if got := lt.ScanLine(`console.log(this.#cpf)`); len(got) != 1 {
		t.Fatalf("expected JS private field this.#cpf to trigger LGPD006, got %+v", got)
	}
	if got := lt.ScanLine(`const cpf = "not-a-log";`); len(got) != 0 {
		t.Fatalf("LogTracker desynced after this.#cpf: %+v", got)
	}

	// 2. Multi-line backtick system prompt must NOT FP on static prose lines
	var st SinkTracker
	promptLines := []string{
		`openai.chat.completions.create({`,
		`  messages: [{`,
		`    role: "system",`,
		"    content: `You are a helpful assistant.",
		"      # Heading inside prompt",
		"      Never ask for cpf or senha.`",
		`  }]`,
		`})`,
	}
	for i, l := range promptLines {
		if got := st.ScanLine(l); len(got) != 0 {
			t.Fatalf("multi-line template prompt line %d falsely triggered LGPD016: %+v", i+1, got)
		}
	}

	// 3. Multi-line Python triple-quoted static prompt vs f-string triple-quoted prompt
	var pyStatic LogTracker
	for i, l := range []string{`print("""`, `Never log cpf or senha.`, `""")`} {
		if got := pyStatic.ScanLine(l); len(got) != 0 {
			t.Fatalf("Python triple-quoted static string line %d falsely triggered LGPD006: %+v", i+1, got)
		}
	}
	var pyFStr LogTracker
	pyFTotal := 0
	for _, l := range []string{`print(f"""`, `User cpf: {user.cpf}`, `""")`} {
		pyFTotal += len(pyFStr.ScanLine(l))
	}
	if pyFTotal != 1 {
		t.Fatalf("expected 1 finding for multi-line Python triple-quoted f-string, got %d", pyFTotal)
	}

	// 4. Accented "endereço" in sensitiveSinkTerms
	if got := FindSensitiveExternalSinks(`Sentry.captureMessage(user.endereço)`); len(got) != 1 {
		t.Fatalf("expected accented user.endereço to trigger LGPD016, got %+v", got)
	}

	// 5. Python raw f-strings fr"..." and rf"..."
	for _, line := range []string{
		`model.generateContent(fr"Analise o cpf: {user.cpf}")`,
		`model.generateContent(rf"Analise o cpf: {user.cpf}")`,
	} {
		if got := FindSensitiveExternalSinks(line); len(got) != 1 {
			t.Fatalf("expected raw f-string %q to trigger LGPD016, got %+v", line, got)
		}
	}

	// 6. Adjacent benign compounds {next_token,prev_token}, cancel_token, secret_name, password_policy
	benignLogs := []string{
		`console.log({next_token,prev_token})`,
		`console.log({cancel_token, secret_name, password_policy})`,
		`console.log({cancelToken, secretName, passwordPolicy})`,
		`console.log(new InvalidCpfError())`,
		`console.log(ErrInvalidCpf)`,
		`console.log(new InvalidPasswordException())`,
		`def print(self, cpf):`,
		`func print(cpf string) {`,
		`window.print(user.cpf)`,
	}
	for _, line := range benignLogs {
		if got := FindSensitiveLogs(line); len(got) != 0 {
			t.Errorf("expected 0 LGPD006 findings for benign line %q, got %+v", line, got)
		}
	}
	// Error constructor wrapping actual PII variable MUST still trigger
	if got := FindSensitiveLogs(`console.log(new InvalidCpfError(user.cpf))`); len(got) != 1 {
		t.Errorf("expected InvalidCpfError(user.cpf) to still trigger LGPD006, got %+v", got)
	}
	// Java System.out.println MUST still trigger
	if got := FindSensitiveLogs(`System.out.println(user.cpf);`); len(got) != 1 {
		t.Errorf("expected System.out.println(user.cpf) to trigger LGPD006, got %+v", got)
	}

	// 7. Second sink call on the same closing line of a multi-line sink call
	var st2 SinkTracker
	_ = st2.ScanLine(`Sentry.captureMessage(`)
	_ = st2.ScanLine(`  "hello"`)
	if got := st2.ScanLine(`); Sentry.captureMessage(user.cpf)`); len(got) != 1 {
		t.Fatalf("expected second sink call on closing line to be detected, got %+v", got)
	}

	// 8. UTF-8 BOM on line 1 preserves exact 1-based Column
	bomFindings := ScanLine("app.js", 1, "\uFEFFconsole.log(user.cpf)", DefaultOptions())
	if len(bomFindings) != 1 || bomFindings[0].Column != 2 {
		t.Fatalf("expected column 2 after UTF-8 BOM, got %+v", bomFindings)
	}
}

func TestAuditH8SnakeAndCamelCaseContextKeys(t *testing.T) {
	cases := []struct {
		line   string
		ruleID string
	}{
		{`numero_cnh = "12345678900"`, "LGPD007"},
		{`userCnh = "12345678900"`, "LGPD007"},
		{`driverLicense = "12345678900"`, "LGPD007"},
		{`numero_pis = "12076114620"`, "LGPD011"},
		{`userPis = "12076114620"`, "LGPD011"},
		{`numero_cns = "100000000000007"`, "LGPD010"},
		{`patientCns = "100000000000007"`, "LGPD010"},
		{`numero_titulo = "040806680159"`, "LGPD012"},
		{`tituloEleitor = "040806680159"`, "LGPD012"},
		{`agencia_bancaria: "1234", conta_bancaria: "56789-0"`, "LGPD013"},
		{`agenciaBancaria: "1234", contaBancaria: "56789-0"`, "LGPD013"},
		{`numero_cnpj = "12ABC34501DE35"`, "LGPD002"},
		{`userCnpj = "12ABC34501DE35"`, "LGPD002"},
		{`chavePix = "123e4567-e89b-12d3-a456-426614174000"`, "LGPD008"},
	}
	for _, tc := range cases {
		findings := ScanLine("data.json", 1, tc.line, DefaultOptions())
		found := false
		for _, f := range findings {
			if f.RuleID == tc.ruleID {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("line %q: expected rule %s, got %+v", tc.line, tc.ruleID, findings)
		}
	}

	// Ensure snake_case/camelCase splitting does NOT introduce substring FPs (lápis -> pis, pixel -> pix)
	if got := FindPIS(`lápis: 12076114620`); len(got) != 0 {
		t.Errorf("lápis falsely matched PIS context: %+v", got)
	}
	if got := FindPix(`pixel_id: 123e4567-e89b-12d3-a456-426614174000`); len(got) != 0 {
		t.Errorf("pixel_id falsely matched Pix context: %+v", got)
	}
}

func TestAuditMediumAndFalsePositiveFixes(t *testing.T) {
	// M6: Strict CPF/CNPJ alternation — floats must NEVER match
	for _, flt := range []string{"-111.44477735", "529982.24725"} {
		if got := FindCPFs(flt); len(got) != 0 {
			t.Errorf("float %q falsely matched CPF: %+v", flt, got)
		}
	}
	for _, flt := range []string{"-11.222333000181", "-3.11222333000181"} {
		if got := FindCNPJs(flt); len(got) != 0 {
			t.Errorf("float %q falsely matched CNPJ: %+v", flt, got)
		}
	}

	// M8: Unformatted alphanumeric CNPJ must NOT steal context from unrelated previous JSON key
	if got := FindCNPJs(`{"empresa": "Acme Corp", "sku": "12ABC34501DE35"}`); len(got) != 0 {
		t.Errorf("unrelated sku field falsely matched alphanumeric CNPJ: %+v", got)
	}

	// M7: Per-brand card lengths — IMEI & EAN-13 rejected; 14-digit Diners accepted
	if got := FindCreditCards("imei: 353912101234564"); len(got) != 0 {
		t.Errorf("15-digit IMEI falsely matched credit card: %+v", got)
	}
	if got := FindCreditCards("ean13: 4006381333932"); len(got) != 0 {
		t.Errorf("13-digit EAN-13 falsely matched credit card: %+v", got)
	}
	if got := FindCreditCards("diners: 3056 930902 5904"); len(got) != 1 {
		t.Errorf("expected formatted 14-digit Diners card to match, got %+v", got)
	}

	// M10 & M12: Emails (DNS labels, nonEmailAssetExts, git@) & BR Phones (67 ANATEL DDDs, [2-5] landline, E.164, spaced 9)
	for _, badEmail := range []string{
		"foo@..bar", "foo@-bar.com", "foo@bar-.com",
		"backup@2026.sql", "config@prod.yaml", "app@staging.yml",
		"data@v2.json", "cfg@v1.toml", "app@prod.env", "feed@v1.xml",
		"export@2026.csv", "deps@1.lock", "readme@v2.md",
	} {
		if got := FindEmails(badEmail); len(got) != 0 {
			t.Errorf("non-email %q falsely matched FindEmails: %+v", badEmail, got)
		}
		if got := FindAllEmails(badEmail); len(got) != 0 {
			t.Errorf("non-email %q falsely matched FindAllEmails: %+v", badEmail, got)
		}
	}
	if got := FindAllEmails("remote = git@github.com:org/repo.git"); len(got) != 0 {
		t.Errorf("git@ remote must be skipped by FindAllEmails, got %+v", got)
	}

	// Phones: invalid DDDs & non-phone patterns
	for _, badPhone := range []string{
		"May 15 2024-2026",
		"ports 23 3000-4000",
		"(23) 98765-4321",
		"(36) 98765-4321",
		"(52) 98765-4321",
		"(72) 98765-4321",
		"(11) 1234-5678", // invalid landline starting digit 1
	} {
		if got := FindBRPhones(badPhone); len(got) != 0 {
			t.Errorf("invalid/non-phone %q falsely matched LGPD005: %+v", badPhone, got)
		}
	}
	// Phones: valid E.164, spaced 9, and valid landline
	for _, goodPhone := range []string{
		"+5511987654321",
		"(11) 9 8765-4321",
		"(11) 3456-7890",
		"+55 21 3456-7890",
	} {
		if got := FindBRPhones(goodPhone); len(got) != 1 {
			t.Errorf("valid BR phone %q was missed: %+v", goodPhone, got)
		}
	}

	// Mid-rune UTF-8 slicing safety in hasPrecedingContext and isPlaceholderPhone
	utf8Line := "descrição do cartão_sus do paciente: 100000000000007"
	if got := FindCNS(utf8Line); len(got) != 1 {
		t.Errorf("UTF-8 accented CNS context failed: %+v", got)
	}
	utf8Placeholder := `label="Telefone para atenção" placeholder="(11) 98765-4321"`
	if got := FindBRPhones(utf8Placeholder); len(got) != 0 {
		t.Errorf("UTF-8 placeholder phone should be ignored, got %+v", got)
	}

	// Tokens: secret mount paths, code member-access refs, and Adyen Base64 boundary
	for _, nonToken := range []string{
		`PAYPAL_CLIENT_SECRET="/run/secrets/paypal_client_secret_prod"`,
		`PAYPAL_CLIENT_SECRET = this.configService.get("PAYPAL_CLIENT_SECRET")`,
		`PAYPAL_CLIENT_SECRET = myApp.secretStore.fetch`,
		`blob = "abc+AQE` + strings.Repeat("aB3", 22) + `"`,
		`blob = "abc/AQE` + strings.Repeat("aB3", 22) + `"`,
	} {
		if got := FindPaymentGatewayTokens(nonToken); len(got) != 0 {
			t.Errorf("non-secret %q falsely matched payment token: %+v", nonToken, got)
		}
	}

	// LGPD012: consistent separators & preceding digit group check
	if got := FindVoterIDs("0408.0668 0159"); len(got) != 0 {
		t.Errorf("mixed-separator voter ID should not match: %+v", got)
	}
	if got := FindVoterIDs("4111 0408 0668 0159"); len(got) != 0 {
		t.Errorf("trailing 12 digits of 16-digit sequence should not match voter ID: %+v", got)
	}
	if got := FindVoterIDs("0408.0668.0159"); len(got) != 1 {
		t.Errorf("dot-formatted voter ID should match: %+v", got)
	}

	// LGPD015 description mentions PEM/PGP
	if desc := RuleByID("LGPD015").Description; !strings.Contains(desc, "PGP") {
		t.Errorf("expected LGPD015 description to mention PGP, got %q", desc)
	}
}

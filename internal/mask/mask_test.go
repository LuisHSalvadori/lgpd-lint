package mask

import (
	"strings"
	"testing"
)

func TestMaskText(t *testing.T) {
	input := `{"nome":"João","cpf":"529.982.247-25","email":"joao.silva@gmail.com","tel":"(11) 98765-4321"}`
	got, st := Text(input)

	if st.CPFs != 1 || st.Emails != 1 || st.Phones != 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if strings.Contains(got, "529.982.247-25") {
		t.Errorf("CPF was not masked: %s", got)
	}
	if strings.Contains(got, "joao.silva@gmail.com") {
		t.Errorf("email was not masked: %s", got)
	}
	if !strings.Contains(got, `"nome":"João"`) {
		t.Errorf("non-PII JSON structure was damaged: %s", got)
	}
	if !strings.Contains(got, "j***@gmail.com") {
		t.Errorf("expected masked email j***@gmail.com, got: %s", got)
	}
}

func TestMaskV11Types(t *testing.T) {
	stripeTok := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz1234"
	input := "cns=700 0000 0000 0005 pis=120.76114.62-0 iban=BR9700360305000010009795493P1 stripe=" + stripeTok
	got, st := Text(input)
	if st.CNS != 1 || st.PIS != 1 || st.Banks != 1 || st.Secrets != 1 {
		t.Fatalf("unexpected v1.1 mask stats: %+v", st)
	}
	if strings.Contains(got, "700 0000 0000 0005") || strings.Contains(got, "120.76114.62-0") ||
		strings.Contains(got, "BR9700360305000010009795493P1") || strings.Contains(got, stripeTok[:10]) {
		t.Fatalf("expected all v1.1 PII/tokens to be masked, got: %s", got)
	}

	bankOut, bankSt := Text("banco: Itaú, agencia: 1234, conta: 56789-0")
	if bankSt.Banks != 1 || strings.Contains(bankOut, "1234") || strings.Contains(bankOut, "56789-0") {
		t.Fatalf("expected bank agency+account to be masked, got stats=%+v out=%s", bankSt, bankOut)
	}

	multiBankOut, multiBankSt := Text(`[{"agencia":"1234","conta":"56789-0"},{"agencia":"4321","conta":"98765-1"}]`)
	if multiBankSt.Banks != 2 || strings.Contains(multiBankOut, "1234") || strings.Contains(multiBankOut, "4321") ||
		strings.Contains(multiBankOut, "56789-0") || strings.Contains(multiBankOut, "98765-1") {
		t.Fatalf("expected all bank records masked, got stats=%+v out=%s", multiBankSt, multiBankOut)
	}
}

func TestMaskAuditRegressions(t *testing.T) {
	// 1. [H4] PGP private key block must be fully masked
	pgp := strings.Join([]string{
		"-----BEGIN PGP PRIVATE KEY BLOCK-----",
		"Version: GnuPG v2",
		"",
		"lQOYBGP1234567890abcdefABCDEF+/==",
		"=AbCd",
		"-----END PGP PRIVATE KEY BLOCK-----",
		"after=ok",
	}, "\n")
	gotPGP, stPGP := Text(pgp)
	if stPGP.Secrets != 1 {
		t.Fatalf("expected 1 masked PGP secret, got %+v", stPGP)
	}
	if strings.Contains(gotPGP, "lQOYBGP") || strings.Contains(gotPGP, "BEGIN PGP") || strings.Contains(gotPGP, "END PGP") {
		t.Fatalf("PGP private key leaked: %q", gotPGP)
	}
	if !strings.Contains(gotPGP, "[REDACTED_PRIVATE_KEY]") || !strings.Contains(gotPGP, "after=ok") {
		t.Fatalf("unexpected PGP masked output: %q", gotPGP)
	}

	// 2. [H5] Inline single-line PEM inside JSON must preserve surrounding JSON structure
	inlineJSON := `{"id":1,"key":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----","ok":true}`
	gotJSON, stJSON := Text(inlineJSON)
	if stJSON.Secrets != 1 {
		t.Fatalf("expected 1 inline PEM secret, got %+v", stJSON)
	}
	wantJSON := `{"id":1,"key":"[REDACTED_PRIVATE_KEY]","ok":true}`
	if gotJSON != wantJSON {
		t.Fatalf("inline PEM damaged JSON:\n got: %s\nwant: %s", gotJSON, wantJSON)
	}

	// 3. [H5] Unclosed PEM BEGIN in log line must NOT wipe remainder of file
	unclosedLog := strings.Join([]string{
		"line 1: startup",
		"line 2: error parsing -----BEGIN RSA PRIVATE KEY----- header",
		"line 3: user cpf=529.982.247-25",
		"line 4: shutdown",
	}, "\n")
	gotLog, stLog := Text(unclosedLog)
	if stLog.Secrets != 1 || stLog.CPFs != 1 {
		t.Fatalf("expected 1 secret header + 1 CPF masked, got %+v", stLog)
	}
	if !strings.Contains(gotLog, "line 3: user cpf=***.***.***-**") || !strings.Contains(gotLog, "line 4: shutdown") {
		t.Fatalf("unclosed PEM header wiped subsequent lines: %q", gotLog)
	}

	// 4. [H6] Full Pix EMV payload with spaces must NOT leak recipient name or city
	pixLine := "pix=00020126580014br.gov.bcb.pix0136123e4567-e89b-12d3-a456-4266141740005204000053039865802BR5913JOAO DA SILVA6009SAO PAULO62070503***6304ABCD"
	gotPix, stPix := Text(pixLine)
	if stPix.Pix != 1 || gotPix != "pix=[REDACTED_PIX]" {
		t.Fatalf("expected full Pix EMV masked without leaking name/city, got stats=%+v out=%q", stPix, gotPix)
	}

	// 5. [L] CRLF preservation + git@ not masked + float not masked
	crlfInput := "remote=git@github.com:org/repo.git\r\nlat=-111.44477735\r\ntel=+5511987654321\r\n"
	gotCRLF, stCRLF := Text(crlfInput)
	if stCRLF.Emails != 0 || stCRLF.CPFs != 0 || stCRLF.Phones != 1 {
		t.Fatalf("unexpected stats for git@/float/E.164: %+v out=%q", stCRLF, gotCRLF)
	}
	if !strings.Contains(gotCRLF, "git@github.com:org/repo.git\r\n") || !strings.Contains(gotCRLF, "-111.44477735\r\n") {
		t.Fatalf("CRLF or non-PII content corrupted: %q", gotCRLF)
	}
	if strings.Contains(gotCRLF, "98765") {
		t.Fatalf("E.164 phone not masked: %q", gotCRLF)
	}
}

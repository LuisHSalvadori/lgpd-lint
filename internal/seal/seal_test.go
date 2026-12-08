package seal

import (
	"strings"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	secret := "super-secret-db-password-123!"
	pass := "minha-senha-mestre-forte"

	enc, err := EncryptValue(secret, pass)
	if err != nil {
		t.Fatalf("EncryptValue failed: %v", err)
	}
	if !IsEncrypted(enc) {
		t.Fatalf("expected ENC[...] format, got %s", enc)
	}
	if strings.Contains(enc, secret) {
		t.Fatal("encrypted value leaked plaintext")
	}

	dec, err := DecryptValue(enc, pass)
	if err != nil {
		t.Fatalf("DecryptValue failed: %v", err)
	}
	if dec != secret {
		t.Fatalf("expected %q, got %q", secret, dec)
	}

	if _, err := DecryptValue(enc, "senha-errada"); err == nil {
		t.Fatal("expected decryption with wrong passphrase to fail")
	}
}

func TestSealAndUnsealEnvSelective(t *testing.T) {
	env := "# App config\nAPP_ENV=production\nDB_PASSWORD=segredo123\nAPI_KEY=chave456\n"
	pass := "chave-mestra"

	sealed, count, err := SealEnv(env, pass, map[string]bool{"DB_PASSWORD": true})
	if err != nil {
		t.Fatalf("SealEnv failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 sealed key, got %d", count)
	}
	if !strings.Contains(sealed, "APP_ENV=production") {
		t.Errorf("non-selected key APP_ENV should stay plaintext:\n%s", sealed)
	}
	if !strings.Contains(sealed, "API_KEY=chave456") {
		t.Errorf("non-selected key API_KEY should stay plaintext:\n%s", sealed)
	}
	if strings.Contains(sealed, "segredo123") {
		t.Errorf("DB_PASSWORD should be encrypted:\n%s", sealed)
	}

	unsealed, uCount, err := UnsealEnv(sealed, pass)
	if err != nil {
		t.Fatalf("UnsealEnv failed: %v", err)
	}
	if uCount != 1 {
		t.Fatalf("expected 1 unsealed key, got %d", uCount)
	}
	if unsealed != env {
		t.Fatalf("round-trip mismatch:\nwant:\n%s\ngot:\n%s", env, unsealed)
	}
}

func TestSealUnsealValueWithSpaces(t *testing.T) {
	env := "SECRET_MSG=\"valor com espaco #1\"\n"
	pass := "chave-mestra"

	sealed, count, err := SealEnv(env, pass, nil)
	if err != nil || count != 1 {
		t.Fatalf("SealEnv failed: count=%d err=%v", count, err)
	}
	unsealed, uCount, err := UnsealEnv(sealed, pass)
	if err != nil || uCount != 1 {
		t.Fatalf("UnsealEnv failed: count=%d err=%v", uCount, err)
	}
	if !strings.Contains(unsealed, `SECRET_MSG="valor com espaco #1"`) {
		t.Fatalf("expected quoted value with spaces to be preserved, got:\n%s", unsealed)
	}
}

func TestSealAADPreventsKeySwapAndHandlesEnvEdgeCases(t *testing.T) {
	env := "\uFEFF# Header comment\nexport DB_PASS=\"hello \\\"world\\\" # prod\" # inline\nAPP_NAME=demo\n"
	pass := "chave-mestra"

	sealed, count, err := SealEnv(env, pass, map[string]bool{"DB_PASS": true})
	if err != nil || count != 1 {
		t.Fatalf("SealEnv failed: count=%d err=%v", count, err)
	}
	if !strings.Contains(sealed, "export DB_PASS=ENC[AES256_GCM,v2,") {
		t.Fatalf("expected v2 envelope with export prefix, got:\n%s", sealed)
	}
	if !strings.Contains(sealed, "# inline") {
		t.Fatalf("expected inline comment to be preserved:\n%s", sealed)
	}

	// Round-trip must not double-escape quotes
	unsealed, uCount, err := UnsealEnv(sealed, pass)
	if err != nil || uCount != 1 {
		t.Fatalf("UnsealEnv failed: count=%d err=%v", uCount, err)
	}
	if unsealed != env {
		t.Fatalf("round-trip mismatch:\nwant:\n%q\ngot:\n%q", env, unsealed)
	}

	// Swap attack: move DB_PASS ciphertext to APP_NAME -> MUST fail GCM AAD verification!
	swapped := strings.Replace(sealed, "export DB_PASS=", "export APP_NAME=", 1)
	if _, _, err := UnsealEnv(swapped, pass); err == nil {
		t.Fatal("SECURITY FAILURE: swapped ciphertext between keys decrypted without error!")
	}
}

func TestSealUnsealMultilineQuotedValues(t *testing.T) {
	env := "APP_NAME=demo\n" +
		"PRIVATE_KEY=\"-----BEGIN PRIVATE KEY-----\n" +
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n" +
		"-----END PRIVATE KEY-----\"\n" +
		"SINGLE_ML='line1\nline2'\n"
	pass := "chave-mestra"

	sealed, count, err := SealEnv(env, pass, map[string]bool{"PRIVATE_KEY": true, "SINGLE_ML": true})
	if err != nil {
		t.Fatalf("SealEnv failed: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 sealed multiline keys, got %d:\n%s", count, sealed)
	}
	if strings.Contains(sealed, "BEGIN PRIVATE KEY") || strings.Contains(sealed, "MIIEvQIBADAN") || strings.Contains(sealed, "line2") {
		t.Fatalf("multiline secret leaked plaintext lines after SealEnv:\n%s", sealed)
	}

	unsealed, uCount, err := UnsealEnv(sealed, pass)
	if err != nil {
		t.Fatalf("UnsealEnv failed: %v", err)
	}
	if uCount != 2 {
		t.Fatalf("expected 2 unsealed keys, got %d", uCount)
	}
	if !strings.Contains(unsealed, `PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----"`) {
		t.Fatalf("unexpected unsealed PEM value:\n%s", unsealed)
	}
	if !strings.Contains(unsealed, `SINGLE_ML="line1\nline2"`) {
		t.Fatalf("unexpected unsealed SINGLE_ML value:\n%s", unsealed)
	}
}

func TestUnsealPreservesSingleQuoteSafetyForDollarValues(t *testing.T) {
	env := "API_SECRET='p@ss$USER$123'\n"
	pass := "chave-mestra"

	sealed, count, err := SealEnv(env, pass, nil)
	if err != nil || count != 1 {
		t.Fatalf("SealEnv failed: count=%d err=%v", count, err)
	}
	unsealed, uCount, err := UnsealEnv(sealed, pass)
	if err != nil || uCount != 1 {
		t.Fatalf("UnsealEnv failed: count=%d err=%v", uCount, err)
	}
	if unsealed != env {
		t.Fatalf("expected single-quoted $ value to be preserved:\nwant: %q\ngot:  %q", env, unsealed)
	}
}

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

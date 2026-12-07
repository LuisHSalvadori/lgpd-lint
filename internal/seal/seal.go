package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	encPrefix   = "ENC[AES256_GCM,v1,"
	encSuffix   = "]"
	saltSize    = 16
	nonceSize   = 12
	keySize     = 32 // AES-256
	pbkdf2Iters = 600_000
)

// EncryptValue encrypts a single string using PBKDF2-HMAC-SHA256 + AES-256-GCM.
// Output format: ENC[AES256_GCM,v1,<base64(salt||nonce||ciphertext)>]
func EncryptValue(plaintext, passphrase string) (string, error) {
	if passphrase == "" {
		return "", errors.New("passphrase cannot be empty")
	}

	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("failed to generate salt: %w", err)
	}

	key, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iters, keySize)
	if err != nil {
		return "", fmt.Errorf("failed to derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, []byte(plaintext), nil)

	payload := make([]byte, 0, saltSize+nonceSize+len(ciphertext))
	payload = append(payload, salt...)
	payload = append(payload, nonce...)
	payload = append(payload, ciphertext...)

	return encPrefix + base64.StdEncoding.EncodeToString(payload) + encSuffix, nil
}

// DecryptValue decrypts a string produced by EncryptValue.
func DecryptValue(encoded, passphrase string) (string, error) {
	if passphrase == "" {
		return "", errors.New("passphrase cannot be empty")
	}
	if !IsEncrypted(encoded) {
		return encoded, nil
	}

	b64 := strings.TrimSuffix(strings.TrimPrefix(encoded, encPrefix), encSuffix)
	payload, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("invalid base64 payload: %w", err)
	}
	if len(payload) < saltSize+nonceSize+1 {
		return "", errors.New("encrypted payload is truncated or invalid")
	}

	salt := payload[:saltSize]
	nonce := payload[saltSize : saltSize+nonceSize]
	ciphertext := payload[saltSize+nonceSize:]

	key, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iters, keySize)
	if err != nil {
		return "", fmt.Errorf("failed to derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("decryption failed: wrong passphrase or tampered data")
	}
	return string(plaintext), nil
}

// IsEncrypted reports whether a value is wrapped in the lgpd-lint ENC[...] envelope.
func IsEncrypted(v string) bool {
	return strings.HasPrefix(v, encPrefix) && strings.HasSuffix(v, encSuffix)
}

// SealEnv encrypts selected keys (or all non-empty keys if targetKeys is empty)
// inside a .env file, keeping comments, blank lines, and variable names readable.
func SealEnv(content, passphrase string, targetKeys map[string]bool) (string, int, error) {
	lines := strings.Split(content, "\n")
	sealedCount := 0

	for i, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			continue
		}

		key := strings.TrimSpace(line[:eqIdx])
		val := strings.TrimSpace(line[eqIdx+1:])
		if val == "" || IsEncrypted(val) {
			continue
		}
		if len(targetKeys) > 0 && !targetKeys[key] {
			continue
		}

		unquoted := unquoteEnvValue(val)
		enc, err := EncryptValue(unquoted, passphrase)
		if err != nil {
			return "", sealedCount, fmt.Errorf("key %s: %w", key, err)
		}

		suffix := ""
		if strings.HasSuffix(rawLine, "\r") {
			suffix = "\r"
		}
		lines[i] = key + "=" + enc + suffix
		sealedCount++
	}

	return strings.Join(lines, "\n"), sealedCount, nil
}

// UnsealEnv decrypts all ENC[...] values inside a .env file.
func UnsealEnv(content, passphrase string) (string, int, error) {
	lines := strings.Split(content, "\n")
	unsealedCount := 0

	for i, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			continue
		}

		key := strings.TrimSpace(line[:eqIdx])
		val := strings.TrimSpace(line[eqIdx+1:])
		if !IsEncrypted(val) {
			continue
		}

		dec, err := DecryptValue(val, passphrase)
		if err != nil {
			return "", unsealedCount, fmt.Errorf("key %s: %w", key, err)
		}

		formatted := formatEnvValue(dec)
		suffix := ""
		if strings.HasSuffix(rawLine, "\r") {
			suffix = "\r"
		}
		lines[i] = key + "=" + formatted + suffix
		unsealedCount++
	}

	return strings.Join(lines, "\n"), unsealedCount, nil
}

func unquoteEnvValue(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

// formatEnvValue safely quotes values containing spaces, tabs, or '#' so .env parsers don't break.
func formatEnvValue(v string) string {
	if strings.ContainsAny(v, " \t#") {
		escaped := strings.ReplaceAll(v, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		return `"` + escaped + `"`
	}
	return v
}

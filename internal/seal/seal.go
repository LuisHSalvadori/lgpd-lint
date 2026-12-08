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
	encPrefixV1 = "ENC[AES256_GCM,v1,"
	encPrefixV2 = "ENC[AES256_GCM,v2,"
	encSuffix   = "]"
	saltSize    = 16
	nonceSize   = 12
	gcmTagSize  = 16
	keySize     = 32 // AES-256
	pbkdf2Iters = 600_000
)

// EncryptValue encrypts a single string using PBKDF2-HMAC-SHA256 + AES-256-GCM (v2, unbound AAD).
func EncryptValue(plaintext, passphrase string) (string, error) {
	return EncryptValueWithAAD(plaintext, passphrase, nil)
}

// EncryptValueWithAAD encrypts plaintext and authenticates optional Additional Authenticated Data
// (e.g. the .env key name) so ciphertext cannot be swapped between variables.
// Output format: ENC[AES256_GCM,v2,<base64(salt||nonce||ciphertext)>]
func EncryptValueWithAAD(plaintext, passphrase string, aad []byte) (string, error) {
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
	defer clear(key)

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

	fullAAD := buildEnvelopeAAD(aad)
	ciphertext := gcm.Seal(nil, nonce, []byte(plaintext), fullAAD)

	payload := make([]byte, 0, saltSize+nonceSize+len(ciphertext))
	payload = append(payload, salt...)
	payload = append(payload, nonce...)
	payload = append(payload, ciphertext...)

	return encPrefixV2 + base64.StdEncoding.EncodeToString(payload) + encSuffix, nil
}

// DecryptValue decrypts a v1 or v2 string produced by EncryptValue.
func DecryptValue(encoded, passphrase string) (string, error) {
	return DecryptValueWithAAD(encoded, passphrase, nil)
}

// DecryptValueWithAAD decrypts a v2 (AAD-authenticated) or legacy v1 envelope.
func DecryptValueWithAAD(encoded, passphrase string, aad []byte) (string, error) {
	if passphrase == "" {
		return "", errors.New("passphrase cannot be empty")
	}
	if !IsEncrypted(encoded) {
		if strings.HasPrefix(encoded, "ENC[") {
			return "", errors.New("malformed or unsupported encryption envelope")
		}
		return encoded, nil
	}

	var b64 string
	var authAAD []byte
	switch {
	case strings.HasPrefix(encoded, encPrefixV2):
		b64 = strings.TrimSuffix(strings.TrimPrefix(encoded, encPrefixV2), encSuffix)
		authAAD = buildEnvelopeAAD(aad)
	case strings.HasPrefix(encoded, encPrefixV1):
		b64 = strings.TrimSuffix(strings.TrimPrefix(encoded, encPrefixV1), encSuffix)
		authAAD = nil // Legacy v1 had no AAD
	default:
		return "", errors.New("unsupported encryption envelope")
	}

	payload, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("invalid base64 payload: %w", err)
	}
	// Verify minimum length (salt + nonce + 16-byte GCM tag) before spending PBKDF2 CPU
	if len(payload) < saltSize+nonceSize+gcmTagSize {
		return "", errors.New("encrypted payload is truncated or invalid")
	}

	salt := payload[:saltSize]
	nonce := payload[saltSize : saltSize+nonceSize]
	ciphertext := payload[saltSize+nonceSize:]

	key, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iters, keySize)
	if err != nil {
		return "", fmt.Errorf("failed to derive key: %w", err)
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, authAAD)
	if err != nil {
		return "", errors.New("decryption failed: wrong passphrase, swapped key, or tampered data")
	}
	out := string(plaintext)
	clear(plaintext)
	return out, nil
}

func buildEnvelopeAAD(aad []byte) []byte {
	const prefix = "AES256_GCM,v2:"
	out := make([]byte, 0, len(prefix)+len(aad))
	out = append(out, prefix...)
	out = append(out, aad...)
	return out
}

// IsEncrypted reports whether a value is wrapped in a v1 or v2 lgpd-lint ENC[...] envelope.
func IsEncrypted(v string) bool {
	return (strings.HasPrefix(v, encPrefixV2) || strings.HasPrefix(v, encPrefixV1)) && strings.HasSuffix(v, encSuffix)
}

// SealEnv encrypts selected keys (or all non-empty keys if targetKeys is empty)
// inside a .env file, binding each ciphertext to its variable name via AES-GCM AAD.
// Handles UTF-8 BOM, "export KEY=VAL", quoted values with escapes, and inline comments.
func SealEnv(content, passphrase string, targetKeys map[string]bool) (string, int, error) {
	hasBOM := strings.HasPrefix(content, "\uFEFF")
	if hasBOM {
		content = strings.TrimPrefix(content, "\uFEFF")
	}

	lines := strings.Split(content, "\n")
	outLines := make([]string, 0, len(lines))
	sealedCount := 0

	for i := 0; i < len(lines); i++ {
		rawLine := lines[i]
		cr := ""
		line := rawLine
		if strings.HasSuffix(line, "\r") {
			cr = "\r"
			line = strings.TrimSuffix(line, "\r")
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			outLines = append(outLines, rawLine)
			continue
		}

		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			outLines = append(outLines, rawLine)
			continue
		}

		rawKeyPart := line[:eqIdx]
		exportPrefix, key := parseEnvKey(rawKeyPart)
		if key == "" {
			outLines = append(outLines, rawLine)
			continue
		}

		afterEq := strings.TrimSpace(line[eqIdx+1:])
		endIdx := i
		endCR := cr
		if quote, unclosed := hasUnclosedQuote(afterEq); unclosed {
			var ml strings.Builder
			ml.WriteString(afterEq)
			closed := false
			for j := i + 1; j < len(lines); j++ {
				nextLine := lines[j]
				nextCR := ""
				if strings.HasSuffix(nextLine, "\r") {
					nextCR = "\r"
					nextLine = strings.TrimSuffix(nextLine, "\r")
				}
				ml.WriteByte('\n')
				ml.WriteString(nextLine)
				if closesQuote(nextLine, quote) {
					endIdx = j
					endCR = nextCR
					afterEq = ml.String()
					closed = true
					break
				}
			}
			if !closed {
				outLines = append(outLines, lines[i:]...)
				break
			}
		}

		valPart, inlineComment := splitEnvValueAndComment(afterEq)
		unquoted := unquoteEnvValue(valPart)
		if unquoted == "" || IsEncrypted(unquoted) || (len(targetKeys) > 0 && !targetKeys[key]) {
			outLines = append(outLines, lines[i:endIdx+1]...)
			i = endIdx
			continue
		}

		enc, err := EncryptValueWithAAD(unquoted, passphrase, []byte(key))
		if err != nil {
			return "", sealedCount, fmt.Errorf("key %s: %w", key, err)
		}

		outLines = append(outLines, exportPrefix+key+"="+enc+inlineComment+endCR)
		sealedCount++
		i = endIdx
	}

	out := strings.Join(outLines, "\n")
	if hasBOM {
		out = "\uFEFF" + out
	}
	return out, sealedCount, nil
}

// UnsealEnv decrypts all ENC[...] values inside a .env file, verifying key-bound AAD.
func UnsealEnv(content, passphrase string) (string, int, error) {
	hasBOM := strings.HasPrefix(content, "\uFEFF")
	if hasBOM {
		content = strings.TrimPrefix(content, "\uFEFF")
	}

	lines := strings.Split(content, "\n")
	unsealedCount := 0

	for i, rawLine := range lines {
		cr := ""
		line := rawLine
		if strings.HasSuffix(line, "\r") {
			cr = "\r"
			line = strings.TrimSuffix(line, "\r")
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			continue
		}

		exportPrefix, key := parseEnvKey(line[:eqIdx])
		if key == "" {
			continue
		}

		valPart, inlineComment := splitEnvValueAndComment(strings.TrimSpace(line[eqIdx+1:]))
		unquoted := unquoteEnvValue(valPart)
		if !IsEncrypted(unquoted) && !strings.HasPrefix(unquoted, "ENC[") {
			continue
		}

		dec, err := DecryptValueWithAAD(unquoted, passphrase, []byte(key))
		if err != nil {
			return "", unsealedCount, fmt.Errorf("key %s: %w", key, err)
		}

		formatted := formatEnvValue(dec)
		lines[i] = exportPrefix + key + "=" + formatted + inlineComment + cr
		unsealedCount++
	}

	out := strings.Join(lines, "\n")
	if hasBOM {
		out = "\uFEFF" + out
	}
	return out, unsealedCount, nil
}

// parseEnvKey extracts an optional "export " prefix and the clean variable name.
func parseEnvKey(raw string) (exportPrefix, key string) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "export\t") {
		rest := strings.TrimSpace(trimmed[len("export"):])
		return "export ", rest
	}
	return "", trimmed
}

// splitEnvValueAndComment separates an env value from any trailing unquoted "# comment".
func splitEnvValueAndComment(val string) (value, comment string) {
	if val == "" {
		return "", ""
	}
	inSingle := false
	inDouble := false
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c == '\\' && inDouble {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && c == '#' {
			// Inline comments start with '#' preceded by whitespace (or at index 0)
			if i == 0 || val[i-1] == ' ' || val[i-1] == '\t' {
				return strings.TrimRight(val[:i], " \t"), " " + val[i:]
			}
		}
	}
	return val, ""
}

func unquoteEnvValue(v string) string {
	if len(v) < 2 {
		return v
	}
	if v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1]
	}
	if v[0] == '"' && v[len(v)-1] == '"' {
		inner := v[1 : len(v)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"':
					b.WriteByte('"')
				case '\\':
					b.WriteByte('\\')
				default:
					b.WriteByte('\\')
					b.WriteByte(inner[i])
				}
			} else {
				b.WriteByte(inner[i])
			}
		}
		return b.String()
	}
	return v
}

// hasUnclosedQuote reports whether a trimmed .env value starts with '"' or '\”
// and does not contain its matching unescaped closing quote on the same line.
func hasUnclosedQuote(s string) (byte, bool) {
	if len(s) == 0 || (s[0] != '"' && s[0] != '\'') {
		return 0, false
	}
	quote := s[0]
	for i := 1; i < len(s); i++ {
		if quote == '"' && s[i] == '\\' {
			i++
			continue
		}
		if s[i] == quote {
			return 0, false
		}
	}
	return quote, true
}

// closesQuote reports whether line contains an unescaped closing quote matching quote.
func closesQuote(line string, quote byte) bool {
	for i := 0; i < len(line); i++ {
		if quote == '"' && line[i] == '\\' {
			i++
			continue
		}
		if line[i] == quote {
			return true
		}
	}
	return false
}

// formatEnvValue safely quotes and escapes values containing whitespace, quotes, newlines, '#', or '$'.
// Uses single quotes when values contain '$' (and no single quote or newline) to prevent shell $VAR expansion.
func formatEnvValue(v string) string {
	if strings.Contains(v, "$") && !strings.ContainsAny(v, "'\r\n") {
		return "'" + v + "'"
	}
	if strings.ContainsAny(v, " \t#\"'\r\n\\$") {
		var b strings.Builder
		b.WriteByte('"')
		for i := 0; i < len(v); i++ {
			switch v[i] {
			case '\\':
				b.WriteString(`\\`)
			case '"':
				b.WriteString(`\"`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				b.WriteByte(v[i])
			}
		}
		b.WriteByte('"')
		return b.String()
	}
	return v
}

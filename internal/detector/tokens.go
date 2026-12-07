package detector

import (
	"regexp"
	"strings"
)

type tokenPattern struct {
	re   *regexp.Regexp
	name string
}

// High-precision payment gateway token patterns (unique prefixes, no trailing \b on non-word chars).
var highPrecisionPaymentTokens = []tokenPattern{
	{regexp.MustCompile(`\bAPP_USR-[0-9]{10,20}-[0-9]{4,8}-[a-fA-F0-9]{20,40}-[0-9]{6,15}\b`), "Mercado Pago"},
	{regexp.MustCompile(`\$aact_[A-Za-z0-9+/=_\-]{20,}`), "Asaas"},
	{regexp.MustCompile(`\bsk_live_51[0-9A-Za-z]{20,}\b`), "Stripe"},
	{regexp.MustCompile(`\brk_live_[0-9A-Za-z]{24,}\b`), "Stripe (Restricted Key)"},
	{regexp.MustCompile(`\bwhsec_[0-9A-Za-z]{32,}\b`), "Stripe (Webhook Secret)"},
	{regexp.MustCompile(`\bsk_live_[0-9A-Za-z]{16,}\b`), "Stripe / Pagar.me"},
	{regexp.MustCompile(`\bak_live_[0-9A-Za-z]{16,}\b`), "Pagar.me"},
	{regexp.MustCompile(`\babc_prod_[0-9A-Za-z]{20,}\b`), "AbacatePay"},
	{regexp.MustCompile(`\bClient_Id_[a-f0-9]{40}\b`), "Efí (Gerencianet)"},
	{regexp.MustCompile(`\bClient_Secret_[a-f0-9]{40}\b`), "Efí (Gerencianet)"},
	{regexp.MustCompile(`\bsq0atp-[0-9A-Za-z\-_]{22,}`), "Square"},
	{regexp.MustCompile(`\bsq0csp-[0-9A-Za-z\-_]{43,}`), "Square"},
	{regexp.MustCompile(`\baccess_token\$(?:production|sandbox)\$[0-9a-z]{16}\$[0-9a-f0-9]{32}\b`), "Braintree"},
	{regexp.MustCompile(`\bAQE[A-Za-z0-9+/=_\-]{60,}`), "Adyen"},
}

// Context-required payment gateway tokens (supports both plain KEY=VAL and JSON "KEY": "VAL", including JWT dots).
var contextPaymentTokens = []tokenPattern{
	{regexp.MustCompile(`(?i)\b(?:PAYPAL_CLIENT_SECRET|PAYPAL_SECRET|PAYPAL_ACCESS_TOKEN)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.]{20,})["']?`), "PayPal"},
	{regexp.MustCompile(`(?i)\b(?:NUPAY_MERCHANT_TOKEN|NUPAY_MERCHANT_KEY|NUPAY_TOKEN|NUPAY_KEY)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.]{20,})["']?`), "NuPay"},
	{regexp.MustCompile(`(?i)\b(?:PAGBANK_TOKEN|PAGSEGURO_TOKEN|PAGBANK_SECRET|PAGSEGURO_SECRET)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.]{24,})["']?`), "PagBank / PagSeguro"},
	{regexp.MustCompile(`(?i)\b(?:OPENPIX_APP_ID|WOOVI_APP_ID|OPENPIX_API_KEY|WOOVI_API_KEY)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.]{24,})["']?`), "OpenPix / Woovi"},
	{regexp.MustCompile(`(?i)\b(?:STONE_API_KEY|STONE_SECRET|STONE_TOKEN)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.]{20,})["']?`), "Stone"},
	{regexp.MustCompile(`(?i)\b(?:CIELO_MERCHANT_KEY|CIELO_CLIENT_SECRET)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.]{24,})["']?`), "Cielo"},
	{regexp.MustCompile(`(?i)\b(?:REDE_TOKEN|REDE_CLIENT_SECRET|EREDE_TOKEN)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.]{20,})["']?`), "Rede"},
	{regexp.MustCompile(`(?i)\b(?:HOTMART_CLIENT_SECRET|HOTMART_BASIC_TOKEN|HOTMART_HOTTOK)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.]{20,})["']?`), "Hotmart"},
	{regexp.MustCompile(`(?i)\b(?:KIWIFY_CLIENT_SECRET|KIWIFY_TOKEN|KIWIFY_API_KEY)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.]{20,})["']?`), "Kiwify"},
}

// High-precision messaging & email API token patterns (heavy PII vectors).
// Resend excludes '_' so snake_case variable names like re_something_very_long_variable_name never match.
var highPrecisionMessagingTokens = []tokenPattern{
	{regexp.MustCompile(`\bEAA[A-Za-z0-9]{80,}\b`), "Meta / WhatsApp Cloud API"},
	{regexp.MustCompile(`api\.z-api\.io/instances/[A-Za-z0-9]+/token/[A-Za-z0-9]+`), "Z-API (WhatsApp)"},
	{regexp.MustCompile(`\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}`), "SendGrid"},
	{regexp.MustCompile(`\bre_[A-Za-z0-9]{24,}\b`), "Resend"},
	{regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`), "Twilio"},
	{regexp.MustCompile(`\b[0-9]{8,11}:AA[A-Za-z0-9_\-]{33}`), "Telegram Bot"},
}

// Context-required messaging API tokens (supports plain and JSON-quoted keys).
var contextMessagingTokens = []tokenPattern{
	{regexp.MustCompile(`(?i)\b(?:EVOLUTION_API_KEY|AUTHENTICATION_API_KEY|ZAPI_CLIENT_TOKEN|WHATSAPP_ACCESS_TOKEN|META_WHATSAPP_TOKEN)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-.]{20,})["']?`), "WhatsApp / Evolution / Z-API"},
}

// PEM / PGP private key header detector (mTLS, ICP-Brasil, SSH/TLS/PGP keys).
var pemPrivateKeyRegex = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)

// FindPaymentGatewayTokens detects exposed API keys from Brazilian and global payment gateways.
func FindPaymentGatewayTokens(line string) []RawMatch {
	return findTokens(line, highPrecisionPaymentTokens, contextPaymentTokens)
}

// FindBRGatewayTokens is kept as a backwards-compatible alias for FindPaymentGatewayTokens.
func FindBRGatewayTokens(line string) []RawMatch {
	return FindPaymentGatewayTokens(line)
}

// FindMessagingTokens detects exposed messaging and email API tokens.
func FindMessagingTokens(line string) []RawMatch {
	return findTokens(line, highPrecisionMessagingTokens, contextMessagingTokens)
}

// FindPrivateKeyHeaders detects PEM/PGP private key blocks in text files.
func FindPrivateKeyHeaders(line string) []RawMatch {
	var matches []RawMatch
	for _, loc := range pemPrivateKeyRegex.FindAllStringIndex(line, -1) {
		matches = append(matches, RawMatch{
			Start: loc[0],
			End:   loc[1],
			Value: line[loc[0]:loc[1]],
			Note:  "Chave Privada PEM",
		})
	}
	return matches
}

func findTokens(line string, highPrecision, contextRequired []tokenPattern) []RawMatch {
	var matches []RawMatch
	type span struct{ start, end int }
	var covered []span
	overlaps := func(s, e int) bool {
		for _, c := range covered {
			if s < c.end && e > c.start {
				return true
			}
		}
		return false
	}

	for _, p := range highPrecision {
		for _, loc := range p.re.FindAllStringIndex(line, -1) {
			if overlaps(loc[0], loc[1]) {
				continue
			}
			val := line[loc[0]:loc[1]]
			if isLowVarietyPlaceholder(val) {
				continue
			}
			covered = append(covered, span{loc[0], loc[1]})
			matches = append(matches, RawMatch{
				Start: loc[0],
				End:   loc[1],
				Value: val,
				Note:  p.name,
			})
		}
	}

	for _, p := range contextRequired {
		for _, loc := range p.re.FindAllStringSubmatchIndex(line, -1) {
			if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
				continue
			}
			start, end := loc[2], loc[3]
			if overlaps(start, end) {
				continue
			}
			val := line[start:end]
			if isPlaceholderSecret(val) {
				continue
			}
			covered = append(covered, span{start, end})
			matches = append(matches, RawMatch{
				Start: start,
				End:   end,
				Value: val,
				Note:  p.name,
			})
		}
	}

	return matches
}

// isLowVarietyPlaceholder rejects dummy tokens with repeated filler like whsec_xxxxxxxx...
func isLowVarietyPlaceholder(val string) bool {
	lower := strings.ToLower(val)
	if strings.Contains(lower, "xxxxxxxx") || strings.Contains(lower, "placeholder") {
		return true
	}
	return false
}

// isPlaceholderSecret filters obvious dummy/example secrets in context-required rules.
func isPlaceholderSecret(val string) bool {
	lower := strings.ToLower(strings.ReplaceAll(val, "-", "_"))
	placeholders := []string{
		"changeme", "your_token", "your_secret", "your_api_key", "your_key",
		"sua_chave", "seu_token", "coloque_aqui", "replace_me", "example",
		"placeholder", "dummy", "fake_token", "test_token", "xxxxxxxx",
	}
	for _, ph := range placeholders {
		if strings.Contains(lower, ph) {
			return true
		}
	}
	seen := make(map[byte]bool, 16)
	for i := 0; i < len(val); i++ {
		seen[val[i]] = true
		if len(seen) >= 6 {
			return false
		}
	}
	return true
}

package detector

import (
	"regexp"
	"strings"
)

var (
	// 11-digit CNH candidate (checked only when CNH context is present on the line)
	cnhRegex        = regexp.MustCompile(`\d{11}`)
	cnhContextRegex = regexp.MustCompile(`(?i)\b(cnh|habilitacao|habilitação|carteira_motorista|driver_license)\b`)

	// Pix EMV Copia-e-Cola payload (always starts with 000201 and includes br.gov.bcb.pix)
	pixEMVRegex = regexp.MustCompile(`000201[0-9A-Za-z._@\-\s/+]{4,40}br\.gov\.bcb\.pix[0-9A-Za-z._@\-\s/+*#]{10,}`)

	// Pix random EVP key (UUID v4) when paired with Pix context on the line
	uuidRegex       = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	pixContextRegex = regexp.MustCompile(`(?i)\b(pix|chave_pix|chavepix|pix_key|pixkey|evp)\b`)

	// Brazilian payment gateway API tokens
	// Mercado Pago production access token: APP_USR-<digits>-<digits>-<hex>-<digits>
	mercadoPagoRegex = regexp.MustCompile(`APP_USR-[0-9]{10,20}-[0-9]{4,8}-[a-fA-F0-9]{20,40}-[0-9]{6,15}`)
	// Asaas API key: $aact_<base64/token>
	asaasRegex = regexp.MustCompile(`\$aact_[A-Za-z0-9+/=_\-]{20,}`)
	// Pagar.me secret/api key: sk_live_<alnum> or ak_live_<alnum>
	pagarmeRegex = regexp.MustCompile(`\b(?:sk|ak)_live_[A-Za-z0-9]{16,}\b`)
)

// IsValidCNH validates an 11-digit Brazilian CNH using the official SENATRAN check-digit algorithm.
func IsValidCNH(raw string) bool {
	digits := onlyDigits(raw)
	if len(digits) != 11 || allSameDigit(digits) {
		return false
	}

	// First check digit
	sum1 := 0
	for i := 0; i < 9; i++ {
		sum1 += int(digits[i]-'0') * (9 - i)
	}
	dv1 := sum1 % 11
	dsc := 0
	if dv1 >= 10 {
		dv1 = 0
		dsc = 2
	}
	if dv1 != int(digits[9]-'0') {
		return false
	}

	// Second check digit
	sum2 := 0
	for i := 0; i < 9; i++ {
		sum2 += int(digits[i]-'0') * (1 + i)
	}
	dv2 := sum2 % 11
	if dsc > 0 {
		if dv2 < dsc {
			dv2 += 9
		} else {
			dv2 -= dsc
		}
	}
	if dv2 >= 10 {
		dv2 = 0
	}
	return dv2 == int(digits[10]-'0')
}

// FindCNHs returns valid CNH matches on lines that mention CNH / driver license context.
func FindCNHs(line string) []RawMatch {
	if !cnhContextRegex.MatchString(line) {
		return nil
	}
	var matches []RawMatch
	for _, loc := range cnhRegex.FindAllStringIndex(line, -1) {
		start, end := loc[0], loc[1]
		if !hasDigitBoundary(line, start, end) {
			continue
		}
		candidate := line[start:end]
		if IsValidCNH(candidate) {
			matches = append(matches, RawMatch{
				Start: start,
				End:   end,
				Value: candidate,
			})
		}
	}
	return matches
}

// FindPix returns Pix EMV payloads and Pix EVP (UUID) keys in Pix context.
func FindPix(line string) []RawMatch {
	var matches []RawMatch

	for _, loc := range pixEMVRegex.FindAllStringIndex(line, -1) {
		val := strings.TrimSpace(line[loc[0]:loc[1]])
		matches = append(matches, RawMatch{
			Start: loc[0],
			End:   loc[0] + len(val),
			Value: val,
			Note:  "Payload Pix EMV",
		})
	}

	if pixContextRegex.MatchString(line) {
		for _, loc := range uuidRegex.FindAllStringIndex(line, -1) {
			matches = append(matches, RawMatch{
				Start: loc[0],
				End:   loc[1],
				Value: line[loc[0]:loc[1]],
				Note:  "Chave Pix aleatória (EVP)",
			})
		}
	}

	return matches
}

// FindBRGatewayTokens detects exposed API keys from major Brazilian payment gateways.
func FindBRGatewayTokens(line string) []RawMatch {
	type pattern struct {
		re   *regexp.Regexp
		name string
	}
	patterns := []pattern{
		{mercadoPagoRegex, "Mercado Pago"},
		{asaasRegex, "Asaas"},
		{pagarmeRegex, "Pagar.me"},
	}

	var matches []RawMatch
	for _, p := range patterns {
		for _, loc := range p.re.FindAllStringIndex(line, -1) {
			matches = append(matches, RawMatch{
				Start: loc[0],
				End:   loc[1],
				Value: line[loc[0]:loc[1]],
				Note:  p.name,
			})
		}
	}
	return matches
}

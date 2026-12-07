package detector

import (
	"regexp"
	"strings"
)

var (
	// 11-digit CNH candidate (checked only when CNH context precedes the candidate locally)
	cnhRegex        = regexp.MustCompile(`\d{11}`)
	cnhContextRegex = regexp.MustCompile(`(?i)\b(cnh|habilitacao|habilitação|carteira_motorista|driver_license)\b`)

	// Pix EMV Copia-e-Cola payload (starts with 000201, case-insensitive br.gov.bcb.pix, no whitespace capture)
	pixEMVRegex = regexp.MustCompile(`(?i)000201[0-9A-Za-z._@\-/+]{4,40}br\.gov\.bcb\.pix[0-9A-Za-z._@\-/+*#]{10,}`)

	// Pix random EVP key (UUID v4) when paired with Pix context on the line
	uuidRegex       = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	pixContextRegex = regexp.MustCompile(`(?i)\b(pix|chave_pix|chavepix|pix_key|pixkey|evp)\b`)
)

// IsValidCNH validates an 11-digit Brazilian CNH using the official SENATRAN check-digit algorithm.
func IsValidCNH(raw string) bool {
	digits := onlyDigits(raw)
	if len(digits) != 11 || allSameDigit(digits) {
		return false
	}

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

// FindCNHs returns valid CNH matches preceded locally by CNH / driver-license context.
func FindCNHs(line string) []RawMatch {
	if !cnhContextRegex.MatchString(line) {
		return nil
	}
	var matches []RawMatch
	for _, loc := range cnhRegex.FindAllStringIndex(line, -1) {
		start, end := loc[0], loc[1]
		if !hasNumericDocBoundary(line, start, end) {
			continue
		}
		if !hasPrecedingContext(line, start, cnhContextRegex, 28) {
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
			if !hasAlnumBoundary(line, loc[0], loc[1]) {
				continue
			}
			// Skip UUIDs embedded inside an already-matched Pix EMV payload
			insideEMV := false
			for _, m := range matches {
				if loc[0] >= m.Start && loc[1] <= m.End {
					insideEMV = true
					break
				}
			}
			if insideEMV || !hasPrecedingContext(line, loc[0], pixContextRegex, 36) {
				continue
			}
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

package detector

import (
	"regexp"
	"strings"
)

var (
	// 11-digit CNH candidate (checked only when CNH context precedes the candidate locally)
	cnhRegex        = regexp.MustCompile(`\d{11}`)
	cnhContextRegex = regexp.MustCompile(`(?i)(?:cnh|habilitacao|habilitação|carteira motorista|driver license)`)

	// Full BACEN BR Code Pix EMV payload through the 6304XXXX CRC terminator
	// (allows spaces in tags 59/60 merchant name & city and dynamic Pix URL characters).
	pixEMVFullRegex = regexp.MustCompile(`(?i)000201[0-9A-Za-z._@\-/+:=?&%]{4,40}br\.gov\.bcb\.pix[^\r\n"'` + "`" + `<>]{10,500}?6304[0-9A-Fa-f]{4}`)

	// Truncated / non-CRC Pix EMV Copia-e-Cola payload fallback (no whitespace capture)
	pixEMVRegex = regexp.MustCompile(`(?i)000201[0-9A-Za-z._@\-/+:=?&%]{4,40}br\.gov\.bcb\.pix[0-9A-Za-z._@\-/+*#:=?&%]{10,}`)

	// Pix random EVP key (UUID v4) when paired with Pix context on the line
	uuidRegex       = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	pixContextRegex = regexp.MustCompile(`(?i)(?:pix|chave pix|chavepix|pix key|pixkey|evp)`)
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
	if !hasContextMatch(line, cnhContextRegex) {
		return nil
	}
	var matches []RawMatch
	for _, loc := range cnhRegex.FindAllStringIndex(line, -1) {
		start, end := loc[0], loc[1]
		if !hasNumericDocBoundary(line, start, end) {
			continue
		}
		if !hasPrecedingContext(line, start, cnhContextRegex, 36) {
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
	overlapsEMV := func(s, e int) bool {
		for _, m := range matches {
			if s < m.End && e > m.Start {
				return true
			}
		}
		return false
	}

	// 1. Prefer full BACEN BR Code payloads ending in 6304XXXX CRC so merchant name/city with spaces are captured whole.
	for _, loc := range pixEMVFullRegex.FindAllStringIndex(line, -1) {
		val := strings.TrimSpace(line[loc[0]:loc[1]])
		// Guard against spanning across two unquoted payloads on the same line
		if len(val) > 6 && strings.Contains(val[6:], "000201") {
			continue
		}
		matches = append(matches, RawMatch{
			Start: loc[0],
			End:   loc[0] + len(val),
			Value: val,
			Note:  "Payload Pix EMV",
		})
	}

	// 2. Fallback for truncated Pix EMV payloads without CRC terminator
	for _, loc := range pixEMVRegex.FindAllStringIndex(line, -1) {
		if overlapsEMV(loc[0], loc[1]) {
			continue
		}
		val := strings.TrimSpace(line[loc[0]:loc[1]])
		matches = append(matches, RawMatch{
			Start: loc[0],
			End:   loc[0] + len(val),
			Value: val,
			Note:  "Payload Pix EMV",
		})
	}

	if hasContextMatch(line, pixContextRegex) {
		for _, loc := range uuidRegex.FindAllStringIndex(line, -1) {
			if !hasAlnumBoundary(line, loc[0], loc[1]) {
				continue
			}
			// Skip UUIDs embedded inside an already-matched Pix EMV payload
			if overlapsEMV(loc[0], loc[1]) || !hasPrecedingContext(line, loc[0], pixContextRegex, 36) {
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

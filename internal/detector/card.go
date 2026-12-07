package detector

import (
	"regexp"
	"strings"
)

// Matches standard credit/debit card layouts (ISO/IEC 7812) without greedily
// consuming trailing space-separated CVVs or expiry dates:
// - 4-4-4-4 / 4-4-4-3 (space or hyphen separated)
// - 4-6-5 (Amex)
// - 13 to 19 contiguous digits
var cardRegex = regexp.MustCompile(`(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{3,4}|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})`)

// IsValidLuhn checks whether a string of digits passes major card IIN/BIN prefix
// validation (Visa, Mastercard, Maestro, Amex, Diners, Elo, Hipercard, Discover) and Luhn checksum.
func IsValidLuhn(raw string) bool {
	digits := onlyDigits(raw)
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	if allSameDigit(digits) {
		return false
	}
	if strings.Contains(raw, " ") && strings.Contains(raw, "-") {
		return false
	}
	if !hasKnownCardIIN(digits) {
		return false
	}

	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

var (
	maestroPrefixes = []string{"5018", "5020", "5038", "5893", "6304", "6759", "6761", "6762", "6763"}
	hiperPrefixes   = []string{"606282", "637095", "637568", "637599", "637609", "637612"}
	eloPrefixes     = []string{
		"4011", "4312", "4389", "4514", "4576",
		"5041", "5066", "5067", "509",
		"6277", "6362", "6363", "650", "6516", "6550",
	}
)

// hasKnownCardIIN checks major credit/debit card IIN/BIN ranges to avoid EAN-13/ID false positives.
func hasKnownCardIIN(d string) bool {
	if len(d) < 6 {
		return false
	}
	// Visa / Visa Electron (4... — standard lengths 13, 16, or 19)
	if d[0] == '4' && (len(d) == 13 || len(d) == 16 || len(d) == 19) {
		return true
	}
	// Mastercard (51-55, 2221-2720)
	if d[0] == '5' && d[1] >= '1' && d[1] <= '5' {
		return true
	}
	if d[:4] >= "2221" && d[:4] <= "2720" {
		return true
	}
	for _, p := range maestroPrefixes {
		if strings.HasPrefix(d, p) {
			return true
		}
	}
	// Amex (34, 37) & Diners Club (300-305, 3095, 36, 38-39) & JCB (3528-3589)
	if strings.HasPrefix(d, "34") || strings.HasPrefix(d, "37") || strings.HasPrefix(d, "36") ||
		strings.HasPrefix(d, "38") || strings.HasPrefix(d, "39") || strings.HasPrefix(d, "3095") ||
		(d[:3] >= "300" && d[:3] <= "305") || (d[:4] >= "3528" && d[:4] <= "3589") {
		return true
	}
	// Discover (6011, 65, 644-649, 622126-622925)
	if strings.HasPrefix(d, "6011") || strings.HasPrefix(d, "65") || (d[:3] >= "644" && d[:3] <= "649") ||
		(d[:6] >= "622126" && d[:6] <= "622925") {
		return true
	}
	for _, p := range hiperPrefixes {
		if strings.HasPrefix(d, p) {
			return true
		}
	}
	for _, p := range eloPrefixes {
		if strings.HasPrefix(d, p) {
			return true
		}
	}
	return false
}

// FindCreditCards returns valid Luhn credit/debit card matches on a line.
func FindCreditCards(line string) []RawMatch {
	var matches []RawMatch
	locs := cardRegex.FindAllStringIndex(line, -1)
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if !hasNumericDocBoundary(line, start, end) {
			continue
		}
		if start >= 2 && line[start-1] == '-' && isDigit(line[start-2]) {
			continue
		}
		if end+1 < len(line) && line[end] == '-' && isDigit(line[end+1]) {
			continue
		}
		candidate := line[start:end]
		if len(candidate) == 14 && IsValidCNPJ(candidate) {
			continue
		}
		if IsValidLuhn(candidate) {
			matches = append(matches, RawMatch{
				Start: start,
				End:   end,
				Value: candidate,
			})
		}
	}
	return matches
}

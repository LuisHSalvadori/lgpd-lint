package detector

import "regexp"

// Matches formatted (123.456.789-01) or unformatted (12345678901) 11-digit CPFs
// bounded by non-digit characters so we don't slice longer numbers.
var cpfRegex = regexp.MustCompile(`(?:^|[^0-9])(\d{3}\.?\d{3}\.?\d{3}-?\d{2})(?:[^0-9]|$)`)

// IsValidCPF validates a Brazilian CPF using the official modulo-11 check digits.
func IsValidCPF(raw string) bool {
	digits := onlyDigits(raw)
	if len(digits) != 11 {
		return false
	}
	if allSameDigit(digits) {
		return false
	}

	// First check digit
	sum := 0
	for i := 0; i < 9; i++ {
		sum += int(digits[i]-'0') * (10 - i)
	}
	rem := (sum * 10) % 11
	if rem == 10 {
		rem = 0
	}
	if rem != int(digits[9]-'0') {
		return false
	}

	// Second check digit
	sum = 0
	for i := 0; i < 10; i++ {
		sum += int(digits[i]-'0') * (11 - i)
	}
	rem = (sum * 10) % 11
	if rem == 10 {
		rem = 0
	}
	return rem == int(digits[10]-'0')
}

// FindCPFs returns all valid CPF matches and their 1-based column positions on a line.
func FindCPFs(line string) []RawMatch {
	var matches []RawMatch
	locs := cpfRegex.FindAllStringSubmatchIndex(line, -1)
	for _, loc := range locs {
		start, end := loc[2], loc[3]
		candidate := line[start:end]
		if IsValidCPF(candidate) {
			matches = append(matches, RawMatch{
				Start: start,
				End:   end,
				Value: candidate,
			})
		}
	}
	return matches
}

func onlyDigits(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			out = append(out, s[i])
		}
	}
	return string(out)
}

func allSameDigit(digits string) bool {
	if len(digits) == 0 {
		return true
	}
	first := digits[0]
	for i := 1; i < len(digits); i++ {
		if digits[i] != first {
			return false
		}
	}
	return true
}

package detector

import "regexp"

// Matches 13 to 19 digits optionally separated by single spaces or hyphens,
// always starting and ending with a digit.
var cardRegex = regexp.MustCompile(`\d(?:[ -]?\d){12,18}`)

// IsValidLuhn checks whether a string of digits passes the Luhn checksum algorithm.
func IsValidLuhn(raw string) bool {
	digits := onlyDigits(raw)
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	if allSameDigit(digits) {
		return false
	}

	// Known major card prefixes (Visa: 4, Mastercard: 5/2, Amex: 3, Elo/Hipercard/Discover: 6)
	first := digits[0]
	if first != '3' && first != '4' && first != '5' && first != '6' && first != '2' {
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

// FindCreditCards returns valid Luhn credit card matches on a line.
func FindCreditCards(line string) []RawMatch {
	var matches []RawMatch
	locs := cardRegex.FindAllStringIndex(line, -1)
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if !hasDigitBoundary(line, start, end) {
			continue
		}
		candidate := line[start:end]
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

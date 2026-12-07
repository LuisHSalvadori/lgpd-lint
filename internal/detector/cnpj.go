package detector

import "regexp"

// Matches formatted (XX.XXX.XXX/XXXX-XX) or unformatted 14-digit CNPJs.
var cnpjRegex = regexp.MustCompile(`\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}`)

// IsValidCNPJ validates a Brazilian CNPJ using the official check-digit algorithm.
func IsValidCNPJ(raw string) bool {
	digits := onlyDigits(raw)
	if len(digits) != 14 {
		return false
	}
	if allSameDigit(digits) {
		return false
	}

	weights1 := [12]int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i := 0; i < 12; i++ {
		sum += int(digits[i]-'0') * weights1[i]
	}
	rem := sum % 11
	d1 := 0
	if rem >= 2 {
		d1 = 11 - rem
	}
	if d1 != int(digits[12]-'0') {
		return false
	}

	weights2 := [13]int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	sum = 0
	for i := 0; i < 13; i++ {
		sum += int(digits[i]-'0') * weights2[i]
	}
	rem = sum % 11
	d2 := 0
	if rem >= 2 {
		d2 = 11 - rem
	}
	return d2 == int(digits[13]-'0')
}

// FindCNPJs returns all valid CNPJ matches on a line.
func FindCNPJs(line string) []RawMatch {
	var matches []RawMatch
	locs := cnpjRegex.FindAllStringIndex(line, -1)
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if !hasDigitBoundary(line, start, end) {
			continue
		}
		candidate := line[start:end]
		if IsValidCNPJ(candidate) {
			matches = append(matches, RawMatch{
				Start: start,
				End:   end,
				Value: candidate,
			})
		}
	}
	return matches
}

package detector

import "regexp"

// Matches formatted (XXX.XXX.XXX-XX) or unformatted 11-digit CPFs (strict alternation
// so floats/coordinates like -111.44477735 or 529982.24725 never match).
// Boundaries are verified in Go (hasNumericDocBoundary) so adjacent values in CSVs
// like "CPF1,CPF2" do not consume each other's delimiter.
var cpfRegex = regexp.MustCompile(`(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})`)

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

// FindCPFs returns all valid CPF matches on a line.
func FindCPFs(line string) []RawMatch {
	var matches []RawMatch
	locs := cpfRegex.FindAllStringIndex(line, -1)
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if !hasNumericDocBoundary(line, start, end) {
			continue
		}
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

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// hasDigitBoundary ensures the match is not a slice inside a longer numeric token.
func hasDigitBoundary(s string, start, end int) bool {
	if start > 0 && isDigit(s[start-1]) {
		return false
	}
	if end < len(s) && isDigit(s[end]) {
		return false
	}
	return true
}

// hasNumericDocBoundary ensures a numeric document/card match is not embedded in a hex hash,
// UUID, alphanumeric identifier, or decimal/GPS float literal (e.g. -23.52998224725).
func hasNumericDocBoundary(s string, start, end int) bool {
	if !hasAlnumBoundary(s, start, end) {
		return false
	}
	if start >= 2 && s[start-1] == '.' && isDigit(s[start-2]) {
		return false
	}
	if end+1 < len(s) && s[end] == '.' && isDigit(s[end+1]) {
		return false
	}
	return true
}

func onlyDigits(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if isDigit(s[i]) {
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

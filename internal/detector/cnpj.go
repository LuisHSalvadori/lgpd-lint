package detector

import (
	"regexp"
	"strings"
)

// Numeric CNPJ (strict formatted XX.XXX.XXX/XXXX-XX or unformatted 14 digits so floats never match)
var cnpjNumericRegex = regexp.MustCompile(`(?:\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\d{14})`)

// Alphanumeric CNPJ (IN RFB nº 2.229/2024, effective July 2026) — case-insensitive:
// Formatted XX.XXX.XXX/XXXX-DD or unformatted [0-9A-Za-z]{12}\d{2} (unformatted requires cnpj context).
var (
	cnpjAlnumFormattedRegex = regexp.MustCompile(`(?i)[0-9A-Z]{2}\.[0-9A-Z]{3}\.[0-9A-Z]{3}/[0-9A-Z]{4}-\d{2}`)
	cnpjAlnumRawRegex       = regexp.MustCompile(`(?i)[0-9A-Z]{12}\d{2}`)
	cnpjContextRegex        = regexp.MustCompile(`(?i)(?:cnpj|inscricao estadual|inscrição estadual|razao social|razão social|empresa)`)
)

// IsValidCNPJ validates both traditional numeric CNPJs and 2026 Alphanumeric CNPJs
// (IN RFB nº 2.229/2024: each base char is converted via ASCII(char) - 48).
func IsValidCNPJ(raw string) bool {
	clean := cleanCNPJChars(raw)
	if len(clean) != 14 {
		return false
	}
	if !isDigit(clean[12]) || !isDigit(clean[13]) {
		return false
	}
	if allSameChar(clean) {
		return false
	}

	weights1 := [12]int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i := 0; i < 12; i++ {
		val := int(clean[i] - '0')
		sum += val * weights1[i]
	}
	rem := sum % 11
	d1 := 0
	if rem >= 2 {
		d1 = 11 - rem
	}
	if d1 != int(clean[12]-'0') {
		return false
	}

	weights2 := [13]int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	sum = 0
	for i := 0; i < 13; i++ {
		val := int(clean[i] - '0')
		sum += val * weights2[i]
	}
	rem = sum % 11
	d2 := 0
	if rem >= 2 {
		d2 = 11 - rem
	}
	return d2 == int(clean[13]-'0')
}

// FindCNPJs returns all valid numeric and 2026 alphanumeric CNPJ matches on a line.
func FindCNPJs(line string) []RawMatch {
	var matches []RawMatch
	seen := map[int]bool{}

	add := func(start, end int) {
		if seen[start] {
			return
		}
		candidate := line[start:end]
		if IsValidCNPJ(candidate) {
			seen[start] = true
			matches = append(matches, RawMatch{
				Start: start,
				End:   end,
				Value: candidate,
			})
		}
	}

	// 1. Numeric CNPJs (require numeric doc boundaries so hex hashes and floats like -11.222333000181 don't match)
	for _, loc := range cnpjNumericRegex.FindAllStringIndex(line, -1) {
		if hasNumericDocBoundary(line, loc[0], loc[1]) {
			add(loc[0], loc[1])
		}
	}

	// 2. Formatted alphanumeric CNPJs (XX.XXX.XXX/XXXX-DD) — unique format, case-insensitive
	for _, loc := range cnpjAlnumFormattedRegex.FindAllStringIndex(line, -1) {
		if hasNumericDocBoundary(line, loc[0], loc[1]) {
			add(loc[0], loc[1])
		}
	}

	// 3. Unformatted alphanumeric CNPJs — require local preceding CNPJ context
	if hasContextMatch(line, cnpjContextRegex) {
		for _, loc := range cnpjAlnumRawRegex.FindAllStringIndex(line, -1) {
			if hasNumericDocBoundary(line, loc[0], loc[1]) && hasPrecedingContext(line, loc[0], cnpjContextRegex, 36) {
				add(loc[0], loc[1])
			}
		}
	}

	return matches
}

func cleanCNPJChars(s string) string {
	upper := strings.ToUpper(s)
	out := make([]byte, 0, 14)
	for i := 0; i < len(upper); i++ {
		c := upper[i]
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') {
			out = append(out, c)
		}
	}
	return string(out)
}

func allSameChar(s string) bool {
	if len(s) == 0 {
		return true
	}
	first := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] != first {
			return false
		}
	}
	return true
}

func hasAlnumBoundary(s string, start, end int) bool {
	if start > 0 && isASCIIAlnum(s[start-1]) {
		return false
	}
	if end < len(s) && isASCIIAlnum(s[end]) {
		return false
	}
	return true
}

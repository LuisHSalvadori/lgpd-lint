package detector

import (
	"regexp"
	"strings"
)

// Matches common logging calls across JS/TS, Python, Go, Java, C#, PHP, Ruby.
var logCallRegex = regexp.MustCompile(`(?i)\b(console\.(log|info|warn|error|debug)|print|println|fmt\.Print(f|ln)?|log\.(Print(f|ln)?|Info|Warn|Error|Debug)|logger\.(info|warn|error|debug|log)|logging\.(info|warning|error|debug))\s*\(([^)]+)\)`)

// Sensitive variable/field keywords that should not be printed to application logs.
var sensitiveLogTerms = []string{
	"cpf", "cnpj", "rg", "cnh", "pis", "titulo_eleitor",
	"senha", "password", "passwd", "secret", "token",
	"cartao", "credit_card", "creditcard", "cvv",
	"endereco", "telefone", "celular", "nascimento",
	"biometria", "saude", "prontuario",
}

// FindSensitiveLogs detects application log statements that appear to print PII or secrets.
func FindSensitiveLogs(line string) []RawMatch {
	trimmed := strings.TrimSpace(line)
	// Skip pure comments
	if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
		return nil
	}

	var matches []RawMatch
	locs := logCallRegex.FindAllStringSubmatchIndex(line, -1)
	for _, loc := range locs {
		fullStart, fullEnd := loc[0], loc[1]
		// The last capture group is the argument list inside (...)
		argsStart, argsEnd := loc[len(loc)-2], loc[len(loc)-1]
		if argsStart < 0 || argsEnd < 0 {
			continue
		}
		argsLower := strings.ToLower(line[argsStart:argsEnd])
		for _, term := range sensitiveLogTerms {
			if containsWord(argsLower, term) {
				matches = append(matches, RawMatch{
					Start: fullStart,
					End:   fullEnd,
					Value: line[fullStart:fullEnd],
					Note:  term,
				})
				break
			}
		}
	}
	return matches
}

// containsWord checks if term appears as an identifier token (bounded by non-letters).
func containsWord(s, term string) bool {
	idx := 0
	for {
		pos := strings.Index(s[idx:], term)
		if pos == -1 {
			return false
		}
		absStart := idx + pos
		absEnd := absStart + len(term)
		leftOK := absStart == 0 || !isASCIILetter(s[absStart-1])
		rightOK := absEnd == len(s) || !isASCIILetter(s[absEnd])
		if leftOK && rightOK {
			return true
		}
		idx = absStart + 1
	}
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

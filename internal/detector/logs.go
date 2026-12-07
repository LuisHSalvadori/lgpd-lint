package detector

import (
	"regexp"
	"strings"
)

// Matches common logging call openings across JS/TS, Python, Go, Java, C#, PHP, Ruby.
var logCallStartRegex = regexp.MustCompile(`(?i)\b(console\.(log|info|warn|error|debug)|print|println|fmt\.Print(f|ln)?|log\.(Print(f|ln)?|Info|Warn|Error|Debug)|logger\.(info|warn|error|debug|log)|logging\.(info|warning|error|debug))\s*\(`)

// Sensitive variable/field keywords that should not be printed to application logs.
var sensitiveLogTerms = []string{
	"cpf", "cnpj", "rg", "cnh", "pis", "titulo_eleitor",
	"senha", "password", "passwd", "secret", "token",
	"cartao", "credit_card", "creditcard", "cvv",
	"endereco", "telefone", "celular", "nascimento",
	"biometria", "saude", "prontuario",
}

// FindSensitiveLogs detects application log statements that appear to print PII or secrets,
// properly handling nested parentheses like console.log(formatDate(), user.cpf).
func FindSensitiveLogs(line string) []RawMatch {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
		return nil
	}

	var matches []RawMatch
	locs := logCallStartRegex.FindAllStringIndex(line, -1)
	for _, loc := range locs {
		callStart := loc[0]
		openParenIdx := loc[1] - 1
		callEnd := findBalancedCloseParen(line, openParenIdx)
		args := line[openParenIdx+1 : callEnd]
		argsLower := strings.ToLower(args)

		for _, term := range sensitiveLogTerms {
			if containsWord(argsLower, term) {
				fullEnd := callEnd
				if fullEnd < len(line) && line[fullEnd] == ')' {
					fullEnd++
				}
				matches = append(matches, RawMatch{
					Start: callStart,
					End:   fullEnd,
					Value: line[callStart:fullEnd],
					Note:  term,
				})
				break
			}
		}
	}
	return matches
}

// findBalancedCloseParen finds the matching ')' for line[openIdx] == '(',
// returning len(line) if the call spans multiple lines.
func findBalancedCloseParen(line string, openIdx int) int {
	depth := 0
	inSingle := false
	inDouble := false
	for i := openIdx; i < len(line); i++ {
		c := line[i]
		if c == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(line)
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

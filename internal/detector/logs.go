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

const maxMultiLineLogDepthLines = 15

// LogTracker tracks open multi-line logging calls across consecutive lines of a file.
type LogTracker struct {
	active         bool
	depth          int
	linesRemaining int
}

// ScanLine detects sensitive logging on a single line while also tracking
// multi-line log calls such as:
//
//	console.log(
//	    "user:",
//	    user.cpf
//	)
func (lt *LogTracker) ScanLine(line string) []RawMatch {
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
		return nil
	}

	var matches []RawMatch

	// 1. If we are inside an unclosed multi-line log call from a previous line, inspect this line.
	if lt.active {
		lt.linesRemaining--
		endIdx, closed := advanceParens(line, 0, &lt.depth)
		segment := line[:endIdx]
		if term := firstSensitiveTerm(segment); term != "" {
			matches = append(matches, RawMatch{
				Start: 0,
				End:   len(trimmed),
				Value: trimmed,
				Note:  term,
			})
		}
		if closed || lt.linesRemaining <= 0 {
			lt.active = false
			lt.depth = 0
			lt.linesRemaining = 0
		}
	}

	// 2. Check for any new log call openings on this line.
	locs := logCallStartRegex.FindAllStringIndex(line, -1)
	for _, loc := range locs {
		callStart := loc[0]
		openParenIdx := loc[1] - 1
		depth := 0
		endIdx, closed := advanceParens(line, openParenIdx, &depth)
		args := line[openParenIdx+1 : endIdx]

		if term := firstSensitiveTerm(args); term != "" {
			fullEnd := endIdx
			if closed && fullEnd < len(line) && line[fullEnd] == ')' {
				fullEnd++
			}
			matches = append(matches, RawMatch{
				Start: callStart,
				End:   fullEnd,
				Value: line[callStart:fullEnd],
				Note:  term,
			})
		}

		if !closed && depth > 0 {
			lt.active = true
			lt.depth = depth
			lt.linesRemaining = maxMultiLineLogDepthLines
		}
	}

	return matches
}

// FindSensitiveLogs detects sensitive log statements on a standalone single line.
func FindSensitiveLogs(line string) []RawMatch {
	var lt LogTracker
	return lt.ScanLine(line)
}

func firstSensitiveTerm(segment string) string {
	lower := strings.ToLower(segment)
	for _, term := range sensitiveLogTerms {
		if containsWord(lower, term) {
			return term
		}
	}
	return ""
}

// advanceParens walks line starting at startIdx, updating *depth for unquoted '(' and ')'.
// Returns the index where depth reached 0 (pointing at ')') and closed=true,
// or len(line) and closed=false if the call remains open across lines.
func advanceParens(line string, startIdx int, depth *int) (int, bool) {
	inSingle := false
	inDouble := false
	for i := startIdx; i < len(line); i++ {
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
			*depth++
		} else if c == ')' {
			*depth--
			if *depth <= 0 {
				*depth = 0
				return i, true
			}
		}
	}
	return len(line), false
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

package detector

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Matches common logging call openings across JS/TS, Python, Go, Java, C#, PHP, Ruby.
var logCallStartRegex = regexp.MustCompile(`(?i)\b(console\.(log|info|warn|error|debug)|print|println|fmt\.Print(f|ln)?|log\.(Print(f|ln)?|Info|Warn|Error|Debug)|logger\.(info|warn|error|debug|log)|logging\.(info|warning|error|debug))\s*\(`)

// Redacts quoted string literals inside LGPD006 previews so raw PII/tokens are never leaked in reports.
var quotedLiteralRegex = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|` + "`[^`]*`")

// Sensitive variable/field keywords that should not be printed to application logs.
var sensitiveLogTerms = []string{
	"cpf", "cnpj", "cns", "cartao_sus", "rg", "cnh", "pis", "titulo_eleitor",
	"senha", "password", "passwd", "secret", "token",
	"cartao", "cartão", "credit_card", "creditcard", "cvv",
	"endereco", "endereço", "telefone", "celular", "nascimento",
	"biometria", "saude", "saúde", "prontuario", "prontuário", "diagnostico", "diagnóstico",
}

const maxMultiLineLogDepthLines = 15

// LogTracker tracks open multi-line logging calls across consecutive lines of a file.
type LogTracker struct {
	active         bool
	depth          int
	linesRemaining int
}

// AdvanceOnly updates multi-line paren state without emitting findings
// (used when a line carries lgpd-lint:ignore so paren depth never desyncs).
func (lt *LogTracker) AdvanceOnly(line string) {
	if lt == nil {
		return
	}
	_ = lt.ScanLine(line)
}

// ScanLine detects sensitive logging on a single line while also tracking
// multi-line log calls such as:
//
//	console.log(
//	    "user:",
//	    user.cpf
//	)
func (lt *LogTracker) ScanLine(line string) []RawMatch {
	clean := strings.TrimPrefix(line, "\uFEFF")
	trimmed := strings.TrimSpace(clean)
	if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "* ") || trimmed == "*" {
		return nil
	}

	var matches []RawMatch

	// 1. If we are inside an unclosed multi-line log call from a previous line, inspect this line.
	codeStart := 0
	if lt.active {
		lt.linesRemaining--
		endIdx, closed := advanceParens(clean, 0, &lt.depth)
		segment := stripInlineComment(clean[:endIdx])
		if term := firstSensitiveTerm(segment); term != "" {
			indent := len(clean) - len(strings.TrimLeft(clean, " \t"))
			matches = append(matches, RawMatch{
				Start: indent,
				End:   len(clean),
				Value: trimmed,
				Note:  term,
			})
		}
		if closed || lt.linesRemaining <= 0 {
			lt.active = false
			lt.depth = 0
			lt.linesRemaining = 0
			if closed && endIdx+1 < len(clean) {
				codeStart = endIdx + 1
			} else {
				return matches
			}
		} else {
			// Still inside the open multi-line log call: do not fall through and overwrite lt.depth
			return matches
		}
	}

	if strings.IndexByte(clean[codeStart:], '(') == -1 {
		return matches
	}

	// 2. Check for any new log call openings on this line (outside trailing comments).
	codeOnly := stripInlineComment(clean[codeStart:])
	locs := logCallStartRegex.FindAllStringIndex(codeOnly, -1)
	for _, loc := range locs {
		callStart := loc[0]
		openParenIdx := loc[1] - 1
		depth := 0
		endIdx, closed := advanceParens(codeOnly, openParenIdx, &depth)
		args := codeOnly[openParenIdx+1 : endIdx]

		if term := firstSensitiveTerm(args); term != "" {
			fullEnd := endIdx
			if closed && fullEnd < len(codeOnly) && codeOnly[fullEnd] == ')' {
				fullEnd++
			}
			matches = append(matches, RawMatch{
				Start: codeStart + callStart,
				End:   codeStart + fullEnd,
				Value: codeOnly[callStart:fullEnd],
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

// RedactLogSnippet replaces quoted string literals, unclosed template literals,
// emails, and long numeric sequences so LGPD006 never leaks raw PII into outputs.
func RedactLogSnippet(snippet string) string {
	return RedactSinkSnippet(snippet)
}

func firstSensitiveTerm(segment string) string {
	inspected := stripStaticStrings(segment)
	inspected = splitCamelCaseForSearch(inspected)
	inspected = benignTokenCompounds.ReplaceAllString(inspected, " ")
	lower := strings.ToLower(inspected)
	for _, term := range sensitiveLogTerms {
		if containsWord(lower, term) {
			return term
		}
	}
	return ""
}

// stripInlineComment removes unquoted // or # comments from a code segment.
func stripInlineComment(s string) string {
	inSingle := false
	inDouble := false
	inBacktick := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if c == '\'' && !inDouble && !inBacktick {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle && !inBacktick {
			inDouble = !inDouble
			continue
		}
		if c == '`' && !inSingle && !inDouble {
			inBacktick = !inBacktick
			continue
		}
		if inSingle || inDouble || inBacktick {
			continue
		}
		if c == '#' {
			return s[:i]
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			return s[:i]
		}
	}
	return s
}

// advanceParens walks line starting at startIdx, updating *depth for unquoted '(' and ')'.
// Properly ignores single-quoted, double-quoted, and backtick strings as well as // and # comments.
func advanceParens(line string, startIdx int, depth *int) (int, bool) {
	inSingle := false
	inDouble := false
	inBacktick := false
	for i := startIdx; i < len(line); i++ {
		c := line[i]
		if c == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if c == '\'' && !inDouble && !inBacktick {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle && !inBacktick {
			inDouble = !inDouble
			continue
		}
		if c == '`' && !inSingle && !inDouble {
			inBacktick = !inBacktick
			continue
		}
		if inSingle || inDouble || inBacktick {
			continue
		}
		if c == '#' || (c == '/' && i+1 < len(line) && line[i+1] == '/') {
			return i, false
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

// containsWord checks if term appears as an identifier token bounded by non-Unicode letters.
// Using unicode.IsLetter prevents false positives on PT-BR words like "órgão" (rg) or "lápis" (pis).
func containsWord(s, term string) bool {
	idx := 0
	for {
		pos := strings.Index(s[idx:], term)
		if pos == -1 {
			return false
		}
		absStart := idx + pos
		absEnd := absStart + len(term)

		leftOK := true
		if absStart > 0 {
			r, _ := utf8.DecodeLastRuneInString(s[:absStart])
			if unicode.IsLetter(r) {
				leftOK = false
			}
		}

		rightOK := true
		if absEnd < len(s) {
			r, _ := utf8.DecodeRuneInString(s[absEnd:])
			if unicode.IsLetter(r) {
				rightOK = false
			}
		}

		if leftOK && rightOK {
			return true
		}
		idx = absStart + 1
	}
}

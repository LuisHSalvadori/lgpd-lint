package detector

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Matches common logging call openings across JS/TS, Python, Go, Java, C#, PHP, Ruby.
var logCallStartRegex = regexp.MustCompile(`(?i)\b(console\.(log|info|warn|error|debug)|System\.out\.print(ln|f)?|print|println|fmt\.Print(f|ln)?|log\.(Print(f|ln)?|Info|Warn|Error|Debug)|logger\.(info|warn|error|debug|log)|logging\.(info|warning|error|debug))\s*\(`)

// Redacts quoted string literals inside LGPD006/LGPD016 previews so raw PII/tokens are never leaked in reports.
var quotedLiteralRegex = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|` + "`(?:\\\\.|[^`\\\\])*`")

// Sensitive variable/field keywords that should not be printed to application logs.
var sensitiveLogTerms = []string{
	"cpf", "cnpj", "cns", "cartao_sus", "rg", "cnh", "pis", "titulo_eleitor",
	"senha", "password", "passwd", "secret", "token",
	"cartao", "cartão", "credit_card", "creditcard", "cvv",
	"endereco", "endereço", "telefone", "celular", "nascimento",
	"biometria", "saude", "saúde", "prontuario", "prontuário", "diagnostico", "diagnóstico",
}

const maxMultiLineLogDepthLines = 15

// parenState tracks balanced parentheses and persistent multi-line string state
// (JS/TS template literals and Python triple-quoted strings) across consecutive lines.
type parenState struct {
	depth           int
	inBacktick      bool
	inTripleQuote   bool
	tripleDelim     byte
	tripleIsFString bool
}

func (ps *parenState) inMultiLineString() bool {
	return ps.inBacktick || ps.inTripleQuote
}

// LogTracker tracks open multi-line logging calls across consecutive lines of a file.
type LogTracker struct {
	active         bool
	state          parenState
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
	bomLen := len(line) - len(clean)
	trimmed := strings.TrimSpace(clean)

	// When not inside a multi-line string literal, skip empty and full-line comment lines.
	if !lt.active || !lt.state.inMultiLineString() {
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") ||
			strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "* ") || trimmed == "*" {
			return nil
		}
	}

	var matches []RawMatch

	// 1. If we are inside an unclosed multi-line log call from a previous line, inspect this line.
	codeStart := 0
	if lt.active {
		lt.linesRemaining--
		endIdx, closed, segment := advanceParensState(clean, 0, &lt.state)
		if term := firstSensitiveTerm(segment); term != "" {
			indent := len(clean) - len(strings.TrimLeft(clean, " \t"))
			matches = append(matches, RawMatch{
				Start: bomLen + indent,
				End:   bomLen + len(clean),
				Value: trimmed,
				Note:  term,
			})
		}
		if closed || lt.linesRemaining <= 0 {
			lt.active = false
			lt.state = parenState{}
			lt.linesRemaining = 0
			if closed && endIdx+1 < len(clean) {
				codeStart = endIdx + 1
			} else {
				return matches
			}
		} else {
			// Still inside the open multi-line log call: do not fall through and overwrite lt.state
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
		matchedCall := codeOnly[loc[0]:loc[1]]
		if isBenignPrintCall(codeOnly, callStart, matchedCall) {
			continue
		}
		openParenIdx := loc[1] - 1
		var ps parenState
		endIdx, closed, args := advanceParensState(codeOnly, openParenIdx, &ps)

		if term := firstSensitiveTerm(args); term != "" {
			fullEnd := endIdx
			if closed && fullEnd < len(codeOnly) && codeOnly[fullEnd] == ')' {
				fullEnd++
			}
			matches = append(matches, RawMatch{
				Start: bomLen + codeStart + callStart,
				End:   bomLen + codeStart + fullEnd,
				Value: codeOnly[callStart:fullEnd],
				Note:  term,
			})
		}

		if !closed && ps.depth > 0 {
			lt.active = true
			lt.state = ps
			lt.linesRemaining = maxMultiLineLogDepthLines
		}
	}

	return matches
}

// isBenignPrintCall filters function declarations (def print(, func print(, function print()
// and browser/object print methods (window.print(, printer.print() when matching bare print/println.
func isBenignPrintCall(codeOnly string, callStart int, matchedCall string) bool {
	lowerCall := strings.ToLower(matchedCall)
	if !strings.HasPrefix(lowerCall, "print") {
		return false
	}
	before := strings.TrimRight(codeOnly[:callStart], " \t")
	if before == "" {
		return false
	}
	if before[len(before)-1] == '.' {
		return true
	}
	// Extract trailing keyword before print(
	i := len(before)
	for i > 0 && (isASCIIAlnum(before[i-1]) || before[i-1] == '_') {
		i--
	}
	kw := strings.ToLower(before[i:])
	switch kw {
	case "def", "func", "function", "fn", "sub", "void", "public", "private", "protected", "static", "async", "override":
		return true
	}
	return false
}

// FindSensitiveLogs detects sensitive log statements on a standalone single line.
func FindSensitiveLogs(line string) []RawMatch {
	var lt LogTracker
	return lt.ScanLine(line)
}

// RedactLogSnippet replaces quoted string literals, unclosed template literals,
// emails, tokens, cards, and long numeric sequences so LGPD006 never leaks raw PII into outputs.
func RedactLogSnippet(snippet string) string {
	return RedactSinkSnippet(snippet)
}

func firstSensitiveTerm(segment string) string {
	lower := cleanSegmentForTermSearch(segment)
	for _, term := range sensitiveLogTerms {
		if containsWord(lower, term) {
			return term
		}
	}
	return ""
}

// stripInlineComment removes unquoted // or whitespace-preceded # comments from a code segment.
// Preserves JS/TS private fields like "this.#cpf" where '#' follows '.' rather than whitespace.
func stripInlineComment(s string) string {
	inSingle := false
	inDouble := false
	inBacktick := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && (inSingle || inDouble || inBacktick) {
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
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			return s[:i]
		}
	}
	return s
}

// isFStringQuotePrefix reports whether the quote at quotePos is preceded by a Python f-string
// (f, F, fr, rf, FR, RF, fR, rF) or C# interpolated string ($, $@, @$) prefix.
func isFStringQuotePrefix(s string, quotePos int) bool {
	if quotePos <= 0 {
		return false
	}
	p1 := s[quotePos-1]
	// Check 2-char prefixes first (fr, rf, $@, @$)
	if quotePos >= 2 {
		p2 := s[quotePos-2]
		two := strings.ToLower(string([]byte{p2, p1}))
		if two == "fr" || two == "rf" || two == "$@" || two == "@$" {
			if quotePos == 2 || !(isASCIIAlnum(s[quotePos-3]) || s[quotePos-3] == '_') {
				return true
			}
		}
	}
	// Check 1-char prefixes (f, F, $)
	if p1 == 'f' || p1 == 'F' || p1 == '$' {
		if quotePos == 1 || !(isASCIIAlnum(s[quotePos-2]) || s[quotePos-2] == '_') {
			return true
		}
	}
	return false
}

// advanceParensState walks line starting at startIdx, updating paren depth and persistent
// multi-line string state (JS backticks and Python triple quotes), while building the
// inspectable code/interpolation segment (excluding static multi-line string prose).
func advanceParensState(line string, startIdx int, ps *parenState) (int, bool, string) {
	var inspect strings.Builder
	inspect.Grow(len(line) - startIdx)

	i := startIdx
	if ps.depth == 0 && !ps.inMultiLineString() && i < len(line) && line[i] == '(' {
		ps.depth = 1
		i++
	}

	inSingle := false
	inDouble := false

	for i < len(line) {
		c := line[i]

		// 1. Inside JS/TS multi-line template literal (`...`): skip static prose, extract ${...}
		if ps.inBacktick {
			if c == '\\' {
				i += 2
				continue
			}
			if c == '`' {
				ps.inBacktick = false
				inspect.WriteByte(' ')
				i++
				continue
			}
			if c == '$' && i+1 < len(line) && line[i+1] == '{' {
				exprStart := i + 2
				j := exprStart
				braceDepth := 1
				qSingle, qDouble := false, false
				for j < len(line) && braceDepth > 0 {
					ch := line[j]
					if ch == '\\' && (qSingle || qDouble) {
						j += 2
						continue
					}
					if ch == '\'' && !qDouble {
						qSingle = !qSingle
					} else if ch == '"' && !qSingle {
						qDouble = !qDouble
					} else if !qSingle && !qDouble {
						if ch == '{' {
							braceDepth++
						} else if ch == '}' {
							braceDepth--
							if braceDepth == 0 {
								break
							}
						}
					}
					j++
				}
				inspect.WriteByte(' ')
				inspect.WriteString(line[exprStart:j])
				inspect.WriteByte(' ')
				if j < len(line) {
					i = j + 1
				} else {
					i = len(line)
				}
				continue
			}
			i++
			continue
		}

		// 2. Inside Python multi-line triple-quoted string ("""...""" or '''...'''):
		// skip static prose, extract {...} only when tripleIsFString is true.
		if ps.inTripleQuote {
			if c == '\\' {
				i += 2
				continue
			}
			if c == ps.tripleDelim && i+2 < len(line) && line[i+1] == ps.tripleDelim && line[i+2] == ps.tripleDelim {
				ps.inTripleQuote = false
				ps.tripleDelim = 0
				ps.tripleIsFString = false
				inspect.WriteByte(' ')
				i += 3
				continue
			}
			if ps.tripleIsFString && c == '{' {
				if i+1 < len(line) && line[i+1] == '{' {
					i += 2
					continue
				}
				exprStart := i + 1
				j := exprStart
				braceDepth := 1
				for j < len(line) && braceDepth > 0 {
					if line[j] == '{' {
						braceDepth++
					} else if line[j] == '}' {
						braceDepth--
						if braceDepth == 0 {
							break
						}
					}
					j++
				}
				inspect.WriteByte(' ')
				inspect.WriteString(line[exprStart:j])
				inspect.WriteByte(' ')
				if j < len(line) {
					i = j + 1
				} else {
					i = len(line)
				}
				continue
			}
			i++
			continue
		}

		// 3. Inside single-line quoted literal: copy verbatim so stripStaticStrings handles JSON keys/f-strings
		if inSingle || inDouble {
			if c == '\\' {
				inspect.WriteByte(c)
				if i+1 < len(line) {
					i++
					inspect.WriteByte(line[i])
				}
				i++
				continue
			}
			if c == '\'' && inSingle {
				inSingle = false
			} else if c == '"' && inDouble {
				inDouble = false
			}
			inspect.WriteByte(c)
			i++
			continue
		}

		// 4. Outside all quotes: check triple quotes, backticks, single/double quotes, comments, parens
		if (c == '"' || c == '\'') && i+2 < len(line) && line[i+1] == c && line[i+2] == c {
			ps.inTripleQuote = true
			ps.tripleDelim = c
			ps.tripleIsFString = isFStringQuotePrefix(line, i)
			inspect.WriteByte(' ')
			i += 3
			continue
		}
		if c == '`' {
			ps.inBacktick = true
			inspect.WriteByte(' ')
			i++
			continue
		}
		if c == '\'' {
			inSingle = true
			inspect.WriteByte(c)
			i++
			continue
		}
		if c == '"' {
			inDouble = true
			inspect.WriteByte(c)
			i++
			continue
		}
		if (c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t')) ||
			(c == '/' && i+1 < len(line) && line[i+1] == '/') {
			return i, false, inspect.String()
		}
		if c == '(' {
			ps.depth++
			inspect.WriteByte(c)
		} else if c == ')' {
			ps.depth--
			if ps.depth <= 0 {
				ps.depth = 0
				return i, true, inspect.String()
			}
			inspect.WriteByte(c)
		} else {
			inspect.WriteByte(c)
		}
		i++
	}
	return len(line), false, inspect.String()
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

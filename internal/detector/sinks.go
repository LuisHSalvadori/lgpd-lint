package detector

import (
	"regexp"
	"sort"
	"strings"
)

type sinkPattern struct {
	re       *regexp.Regexp
	provider string
}

var externalSinkPatterns = []sinkPattern{
	// AI / LLM SDKs (qualified so local ORMs like prisma.messages.create don't false-positive)
	{regexp.MustCompile(`(?i)\bchat\.completions\.create\s*\(`), "OpenAI"},
	{regexp.MustCompile(`(?i)\b(?:openai|client)\.responses\.create\s*\(`), "OpenAI"},
	{regexp.MustCompile(`\b(?:Chat\.Completions|Responses)\.New\s*\(`), "OpenAI (Go SDK)"},
	{regexp.MustCompile(`(?i)\b(?:anthropic|claude|client)\.messages\.(?:create|stream)\s*\(`), "Anthropic"},
	{regexp.MustCompile(`\b(?:generateContent|generateContentStream|generate_content|generate_content_stream|GenerateContent|GenerateContentStream)\s*\(`), "Google Gemini"},
	{regexp.MustCompile(`(?i)\b[a-z0-9_]*(?:chain|llm|agent|executor|runnable|prompt|langchain|chat_?model|assistant)[a-z0-9_]*\.(?:a?invoke|batch|stream|predict(?:_messages)?)\s*\(`), "LangChain"},

	// Error Trackers & Observability SDKs
	{regexp.MustCompile(`(?i)\bsentry(?:_sdk)?\.(?:capture_?exception|capture_?message|set_?user|set_?extra|set_?context|set_?tags?|add_?breadcrumb)\s*\(`), "Sentry"},
	{regexp.MustCompile(`(?i)\bscope\.(?:set_?user|set_?extra|set_?context|set_?tags?)\s*\(`), "Sentry (Scope)"},
	{regexp.MustCompile(`(?i)\b(?:ddtrace\.(?:tracer\.)?(?:trace|wrap|start_?span)|(?:dd_?tracer?|datadog_?logs|DD_LOGS)(?:\.logger)?\.(?:trace|start_?span|set_?tag|set_?tags|info|warn|warning|error|debug|log)|(?:tracer|span)\.(?:set_?tag|set_?tags|SetTag))\s*\(`), "Datadog"},
	{regexp.MustCompile(`(?i)\bbugsnag\.(?:notify|set_?user|leave_?breadcrumb)\s*\(`), "Bugsnag"},
	{regexp.MustCompile(`(?i)\bnewrelic(?:\.agent)?\.(?:record_?custom_?event|add_?custom_?(?:attribute|parameter)s?|notice_?error|set_?user_?id|NoticeError|RecordCustomEvent)\s*\(`), "NewRelic"},
}

var sensitiveSinkTerms = []string{
	"cpf", "cnpj", "cns", "cartao_sus", "rg", "cnh", "pis", "titulo_eleitor", "passaporte",
	"prontuario", "prontuário", "saude", "saúde", "biometria", "cid10", "diagnostico", "diagnóstico",
	"cartao", "cartão", "credit_card", "creditcard", "cvv", "conta_bancaria", "dados_bancarios", "chave_pix", "iban",
	"senha", "password", "passwd", "secret", "access_token", "refresh_token", "auth_token", "id_token", "session_token", "bearer_token", "api_key", "private_key", "token",
	"endereco", "endereço", "telefone", "celular", "nascimento",
}

// Benign LLM / pagination / CSRF / cancellation / metadata identifiers (matches both snake_case and post-camelCase spaced forms).
// Captures leading/trailing delimiters so adjacent compounds like "{next_token,prev_token}" preserve delimiters across passes.
var benignTokenCompounds = regexp.MustCompile(`(?i)(^|[^a-z])(?:(?:max|min|eos|bos|pad|stop|unk|cls|sep|mask|input|output|prompt|completion|total|cached|page|next|prev|cursor|csrf|xsrf|cancel|cancellation)[_ ]tokens?|token[_ ](?:count|limit|usage|type|budget|ids?|expires?|expiry|expiration|ttl|validity|valid|until|lifetime|age|status|length|len)|secret[_ ]names?|password[_ ]polic(?:y|ies))($|[^a-z])`)

// Error / exception class and sentinel identifiers (e.g. InvalidCpfError, PasswordException, ErrInvalidCpf)
// are error types, not PII values.
var errorIdentRegex = regexp.MustCompile(`\b(?:Err[A-Z][A-Za-z0-9_]*|[A-Za-z0-9_]*(?:Error|Exception))\b`)

var (
	staticQuotedRegex        = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|` + "`(?:\\\\.|[^`\\\\])*`")
	tripleQuotedLiteralRegex = regexp.MustCompile(`"""[\s\S]*?"""|'''[\s\S]*?'''`)
	longNumPreviewRegex      = regexp.MustCompile(`\b\d[\d.\-/]{6,}\d\b`)
	spacedNumPreviewRegex    = regexp.MustCompile(`\b\d{3,4}(?:[ \-]\d{3,6}){2,3}\b`)
	emailPreviewRegex        = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
)

const maxMultiLineSinkDepthLines = 25

// SinkTracker tracks open multi-line external AI/telemetry SDK calls across consecutive lines.
type SinkTracker struct {
	active         bool
	state          parenState
	linesRemaining int
	provider       string
}

// AdvanceOnly updates paren tracking on lgpd-lint:ignore lines without emitting findings.
func (st *SinkTracker) AdvanceOnly(line string) {
	if st == nil {
		return
	}
	_ = st.ScanLine(line)
}

// ScanLine detects sensitive PII variables passed to external AI/observability SDKs
// across single-line and multi-line calls.
func (st *SinkTracker) ScanLine(line string) []RawMatch {
	clean := strings.TrimPrefix(line, "\uFEFF")
	bomLen := len(line) - len(clean)
	trimmed := strings.TrimSpace(clean)

	// When not inside a multi-line string literal, skip empty and full-line comment lines.
	if !st.active || !st.state.inMultiLineString() {
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") ||
			strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "* ") || trimmed == "*" {
			return nil
		}
	}

	var matches []RawMatch

	codeStart := 0
	if st.active {
		st.linesRemaining--
		endIdx, closed, segment := advanceParensState(clean, 0, &st.state)
		if term := firstSensitiveSinkTerm(segment); term != "" {
			indent := len(clean) - len(strings.TrimLeft(clean, " \t"))
			matches = append(matches, RawMatch{
				Start: bomLen + indent,
				End:   bomLen + len(clean),
				Value: trimmed,
				Note:  st.provider + " (" + term + ")",
			})
		}
		if closed || st.linesRemaining <= 0 {
			st.active = false
			st.state = parenState{}
			st.linesRemaining = 0
			st.provider = ""
			if closed && endIdx+1 < len(clean) {
				codeStart = endIdx + 1
			} else {
				return matches
			}
		} else {
			// Still inside the open multi-line sink call: do not overwrite outer state
			return matches
		}
	}

	codeOnly := stripInlineComment(clean[codeStart:])
	for _, sp := range externalSinkPatterns {
		locs := sp.re.FindAllStringIndex(codeOnly, -1)
		for _, loc := range locs {
			callStart := loc[0]
			openParenIdx := loc[1] - 1
			var ps parenState
			endIdx, closed, args := advanceParensState(codeOnly, openParenIdx, &ps)

			if term := firstSensitiveSinkTerm(args); term != "" {
				fullEnd := endIdx
				if closed && fullEnd < len(codeOnly) && codeOnly[fullEnd] == ')' {
					fullEnd++
				}
				matches = append(matches, RawMatch{
					Start: bomLen + codeStart + callStart,
					End:   bomLen + codeStart + fullEnd,
					Value: codeOnly[callStart:fullEnd],
					Note:  sp.provider + " (" + term + ")",
				})
			}

			if !closed && ps.depth > 0 && !st.active {
				st.active = true
				st.state = ps
				st.linesRemaining = maxMultiLineSinkDepthLines
				st.provider = sp.provider
			}
		}
	}

	return matches
}

// FindSensitiveExternalSinks detects external AI/telemetry PII sinks on a standalone line.
func FindSensitiveExternalSinks(line string) []RawMatch {
	var st SinkTracker
	return st.ScanLine(line)
}

const redactedLiteralSentinel = "\x00LIT\x00"

// RedactSinkSnippet redacts quoted strings (including unmatched multi-line backticks/quotes),
// detected PII/API tokens/cards/CNS/IBAN/Pix/phones, emails, and long numeric sequences
// so LGPD006 and LGPD016 reports never leak raw PII or secrets.
func RedactSinkSnippet(snippet string) string {
	redacted := tripleQuotedLiteralRegex.ReplaceAllString(snippet, redactedLiteralSentinel)
	redacted = quotedLiteralRegex.ReplaceAllString(redacted, redactedLiteralSentinel)

	// Redact any unmatched/unclosed multi-line literal delimiters (backticks, triple quotes, quotes)
	// so closing lines like "${user.cpf} card 4532 ... token sk_live_...`" never leak text before the delimiter.
	for _, delim := range []string{"`", `"""`, `'''`, `"`, `'`} {
		redacted = redactUnmatchedDelimiter(redacted, delim)
	}

	// Redact any remaining detected raw PII/API keys/cards/CNS/Pix/IBAN/phones in unquoted text
	redacted = redactDetectedPIIAndTokens(redacted)
	redacted = emailPreviewRegex.ReplaceAllString(redacted, "<redacted-email>")
	redacted = longNumPreviewRegex.ReplaceAllString(redacted, "<redacted-num>")
	redacted = spacedNumPreviewRegex.ReplaceAllString(redacted, "<redacted-num>")

	return strings.ReplaceAll(redacted, redactedLiteralSentinel, `"<redacted>"`)
}

func redactUnmatchedDelimiter(s, delim string) string {
	idx := strings.Index(s, delim)
	if idx == -1 {
		return s
	}
	// For single quote, skip contractions/apostrophes embedded between two ASCII letters (e.g. don't)
	if delim == "'" && idx > 0 && idx+1 < len(s) && isASCIILetter(s[idx-1]) && isASCIILetter(s[idx+1]) {
		return s
	}
	after := strings.TrimSpace(s[idx+len(delim):])
	// Closing delimiter of a multi-line literal (e.g. `...secret`);` or `...secret`,`)
	if after == "" || strings.HasPrefix(after, ")") || strings.HasPrefix(after, ",") ||
		strings.HasPrefix(after, ";") || strings.HasPrefix(after, "}") ||
		strings.HasPrefix(after, "]") || strings.HasPrefix(after, "+") {
		return redactedLiteralSentinel + s[idx+len(delim):]
	}
	before := s[:idx]
	// Opening delimiter after a call/assignment prefix (e.g. `console.log(\`secret...`)
	if strings.ContainsAny(before, "(=:") && !strings.Contains(before, "${") {
		return before + redactedLiteralSentinel
	}
	// Ambiguous unmatched quote/backtick: safely redact the entire snippet
	return redactedLiteralSentinel
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func redactDetectedPIIAndTokens(s string) string {
	type rep struct {
		start int
		end   int
		val   string
	}
	var reps []rep
	overlaps := func(start, end int) bool {
		for _, r := range reps {
			if start < r.end && end > r.start {
				return true
			}
		}
		return false
	}
	addAll := func(matches []RawMatch, placeholder string) {
		for _, m := range matches {
			if !overlaps(m.Start, m.End) {
				reps = append(reps, rep{m.Start, m.End, placeholder})
			}
		}
	}

	addAll(FindPrivateKeyHeaders(s), "<redacted-key>")
	addAll(FindPaymentGatewayTokens(s), "<redacted-token>")
	addAll(FindMessagingTokens(s), "<redacted-token>")
	addAll(FindPix(s), "<redacted-pix>")
	addAll(FindCNS(s), "<redacted-cns>")
	addAll(FindCreditCards(s), "<redacted-card>")
	addAll(FindCNPJs(s), "<redacted-cnpj>")
	addAll(FindCNHs(s), "<redacted-cnh>")
	addAll(FindPIS(s), "<redacted-pis>")
	addAll(FindVoterIDs(s), "<redacted-doc>")
	addAll(FindBankAccounts(s), "<redacted-bank>")
	addAll(FindBankAccountFieldSpans(s), "<redacted-bank>")
	addAll(FindCPFs(s), "<redacted-cpf>")
	addAll(FindAllEmails(s), "<redacted-email>")
	addAll(FindBRPhones(s), "<redacted-phone>")

	if len(reps) == 0 {
		return s
	}
	sort.Slice(reps, func(i, j int) bool { return reps[i].start < reps[j].start })
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	for _, r := range reps {
		if r.start < pos {
			continue
		}
		b.WriteString(s[pos:r.start])
		b.WriteString(r.val)
		pos = r.end
	}
	b.WriteString(s[pos:])
	return b.String()
}

func cleanSegmentForTermSearch(segment string) string {
	inspected := stripStaticStrings(segment)
	// Strip error/exception class and sentinel identifiers before splitting camelCase
	inspected = errorIdentRegex.ReplaceAllString(inspected, " ")
	// Split camelCase and acronym boundaries (e.g. stopToken -> stop Token, CPFNumber -> CPF Number)
	inspected = splitCamelCaseForSearch(inspected)
	// Two passes strip adjacent benign compounds like "{next_token,prev_token}" cleanly
	inspected = benignTokenCompounds.ReplaceAllString(inspected, "${1} ${2}")
	inspected = benignTokenCompounds.ReplaceAllString(inspected, "${1} ${2}")
	return strings.ToLower(inspected)
}

func firstSensitiveSinkTerm(segment string) string {
	lower := cleanSegmentForTermSearch(segment)
	for _, term := range sensitiveSinkTerms {
		if containsWord(lower, term) {
			return term
		}
	}
	return ""
}

// stripStaticStrings replaces non-interpolated string literals (including backticks without ${)
// with spaces, while preserving interpolated strings and JSON/dict keys followed by ':'.
func stripStaticStrings(s string) string {
	locs := staticQuotedRegex.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}

	var b strings.Builder
	last := 0
	for _, loc := range locs {
		b.WriteString(s[last:loc[0]])
		lit := s[loc[0]:loc[1]]
		rest := strings.TrimLeft(s[loc[1]:], " \t")
		before := strings.TrimRight(s[:loc[0]], " \t")
		prevCh := byte(0)
		if len(before) > 0 {
			prevCh = before[len(before)-1]
		}

		keep := false
		replacement := " "
		isFString := isFStringQuotePrefix(s, loc[0]) && strings.Contains(lit, "{")
		if strings.Contains(lit, "${") {
			// JS/TS template literal: inspect only the interpolated ${...} expressions,
			// never the static prose ("Senha incorreta para ${ip}" -> "ip").
			replacement = " " + extractInterpolations(lit, "${") + " "
		} else if isFString {
			// Python f-string (f/fr/rf) or C# $"..." interpolated string: inspect only {...} expressions.
			replacement = " " + extractInterpolations(lit, "{") + " "
		} else if strings.HasPrefix(rest, ":") && prevCh != '?' {
			// Keep quoted dictionary/JSON keys like "cpf": val, but NOT ternary expressions (? "Senha": ...)
			keep = true
		}
		// printf-style literals ("cpf=%s") are dropped: the actual values are passed as separate arguments.

		if keep {
			b.WriteString(lit)
		} else {
			b.WriteString(replacement)
		}
		last = loc[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// extractInterpolations returns the space-joined expressions inside ${...} (JS) or {...} (Python f-strings).
func extractInterpolations(lit, open string) string {
	var out []string
	i := 0
	for {
		idx := strings.Index(lit[i:], open)
		if idx < 0 {
			break
		}
		start := i + idx + len(open)
		depth := 1
		j := start
		for j < len(lit) && depth > 0 {
			switch lit[j] {
			case '{':
				depth++
			case '}':
				depth--
			}
			if depth > 0 {
				j++
			}
		}
		if j > len(lit) {
			j = len(lit)
		}
		out = append(out, lit[start:j])
		if j >= len(lit) {
			break
		}
		i = j + 1
	}
	return strings.Join(out, " ")
}

func splitCamelCaseForSearch(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i, r := range runes {
		if i > 0 && r >= 'A' && r <= 'Z' {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z' && nextLower) {
				b.WriteByte(' ')
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

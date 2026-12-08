package detector

import (
	"regexp"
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
	"endereco", "telefone", "celular", "nascimento",
}

// Benign LLM / pagination / CSRF / cancellation token identifiers (matches both snake_case and post-camelCase spaced forms).
var benignTokenCompounds = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:max|min|eos|bos|pad|stop|unk|cls|sep|mask|input|output|prompt|completion|total|cached|page|next|prev|cursor|csrf|xsrf|cancellation)[_ ]tokens?(?:$|[^a-z])|(?:^|[^a-z])token[_ ](?:count|limit|usage|type|budget|ids?|expires?|expiry|expiration|ttl|validity|valid|until|lifetime|age|status|length|len)(?:$|[^a-z])`)

var (
	staticQuotedRegex   = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|` + "`[^`]*`")
	longNumPreviewRegex = regexp.MustCompile(`\b\d[\d.\-/]{6,}\d\b`)
	emailPreviewRegex   = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
)

const maxMultiLineSinkDepthLines = 25

// SinkTracker tracks open multi-line external AI/telemetry SDK calls across consecutive lines.
type SinkTracker struct {
	active         bool
	depth          int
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
	trimmed := strings.TrimSpace(clean)
	if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "* ") || trimmed == "*" {
		return nil
	}

	var matches []RawMatch

	if st.active {
		st.linesRemaining--
		endIdx, closed := advanceParens(clean, 0, &st.depth)
		segment := stripInlineComment(clean[:endIdx])
		if term := firstSensitiveSinkTerm(segment); term != "" {
			indent := len(clean) - len(strings.TrimLeft(clean, " \t"))
			matches = append(matches, RawMatch{
				Start: indent,
				End:   len(clean),
				Value: trimmed,
				Note:  st.provider + " (" + term + ")",
			})
		}
		if closed || st.linesRemaining <= 0 {
			st.active = false
			st.depth = 0
			st.linesRemaining = 0
			st.provider = ""
		}
		// Avoid overwriting outer multi-line tracker state with an inner call
		return matches
	}

	codeOnly := stripInlineComment(clean)
	for _, sp := range externalSinkPatterns {
		locs := sp.re.FindAllStringIndex(codeOnly, -1)
		for _, loc := range locs {
			callStart := loc[0]
			openParenIdx := loc[1] - 1
			depth := 0
			endIdx, closed := advanceParens(codeOnly, openParenIdx, &depth)
			args := codeOnly[openParenIdx+1 : endIdx]

			if term := firstSensitiveSinkTerm(args); term != "" {
				fullEnd := endIdx
				if closed && fullEnd < len(codeOnly) && codeOnly[fullEnd] == ')' {
					fullEnd++
				}
				matches = append(matches, RawMatch{
					Start: callStart,
					End:   fullEnd,
					Value: codeOnly[callStart:fullEnd],
					Note:  sp.provider + " (" + term + ")",
				})
			}

			if !closed && depth > 0 && !st.active {
				st.active = true
				st.depth = depth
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

// RedactSinkSnippet redacts quoted strings (including unclosed multi-line backticks),
// emails, and long numeric sequences so LGPD016 reports never leak raw PII.
func RedactSinkSnippet(snippet string) string {
	redacted := quotedLiteralRegex.ReplaceAllString(snippet, `"<redacted>"`)
	if idx := strings.IndexByte(redacted, '`'); idx != -1 {
		redacted = redacted[:idx] + "`<redacted>`"
	}
	redacted = emailPreviewRegex.ReplaceAllString(redacted, "<redacted-email>")
	return longNumPreviewRegex.ReplaceAllString(redacted, "<redacted-num>")
}

func firstSensitiveSinkTerm(segment string) string {
	inspected := stripStaticStrings(segment)
	// Split camelCase and acronym boundaries first (e.g. stopToken -> stop Token, CPFNumber -> CPF Number)
	inspected = splitCamelCaseForSearch(inspected)
	inspected = benignTokenCompounds.ReplaceAllString(inspected, " ")
	lower := strings.ToLower(inspected)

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
		isFString := loc[0] > 0 && (s[loc[0]-1] == 'f' || s[loc[0]-1] == 'F') && strings.Contains(lit, "{")
		if strings.Contains(lit, "${") {
			// JS/TS template literal: inspect only the interpolated ${...} expressions,
			// never the static prose ("Senha incorreta para ${ip}" -> "ip").
			replacement = " " + extractInterpolations(lit, "${") + " "
		} else if isFString {
			// Python f-string: inspect only {...} expressions.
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

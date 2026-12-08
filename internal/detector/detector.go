package detector

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// RawMatch represents a single raw match inside a line of text.
type RawMatch struct {
	Start int    // 0-based byte offset
	End   int    // 0-based byte offset (exclusive)
	Value string // Matched substring
	Note  string // Optional context (e.g. matched sensitive variable name or provider)
}

// Options controls which rules run during scanning.
type Options struct {
	MinSeverity  Severity
	IncludeLogs  bool
	IncludeSinks bool
}

// DefaultOptions returns standard scanning options.
func DefaultOptions() Options {
	return Options{
		MinSeverity:  SeverityLow,
		IncludeLogs:  true,
		IncludeSinks: true,
	}
}

// ScanLine runs all enabled LGPD detectors against a standalone single line.
func ScanLine(file string, lineNum int, line string, opts Options) []Finding {
	return ScanLineWithTrackers(file, lineNum, line, opts, nil, nil)
}

// ScanLineWithTracker runs all enabled detectors on a line with a persistent LogTracker.
func ScanLineWithTracker(file string, lineNum int, line string, opts Options, lt *LogTracker) []Finding {
	return ScanLineWithTrackers(file, lineNum, line, opts, lt, nil)
}

// ScanLineWithTrackers runs all enabled detectors on a line with persistent LogTracker and SinkTracker.
func ScanLineWithTrackers(file string, lineNum int, line string, opts Options, lt *LogTracker, st *SinkTracker) []Finding {
	// Allow explicit developer suppression on a line while still advancing multi-line tracker state
	if strings.Contains(line, "lgpd-lint:ignore") {
		if opts.IncludeLogs && lt != nil {
			lt.AdvanceOnly(line)
		}
		if opts.IncludeSinks && st != nil {
			st.AdvanceOnly(line)
		}
		return nil
	}

	var findings []Finding
	minRank := SeverityRank(opts.MinSeverity)

	addFinding := func(ruleID string, m RawMatch, msg string) {
		rule := RuleByID(ruleID)
		if SeverityRank(rule.Severity) < minRank {
			return
		}
		preview := RedactPreview(m.Value)
		if ruleID == "LGPD006" {
			preview = RedactLogSnippet(m.Value)
		} else if ruleID == "LGPD016" {
			preview = RedactSinkSnippet(m.Value)
		} else if ruleID == "LGPD015" {
			preview = m.Value // PEM header itself is non-secret metadata
		}
		col := 1
		if m.Start > 0 && m.Start <= len(line) {
			col = utf8.RuneCountInString(line[:m.Start]) + 1
		}
		findings = append(findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			File:     file,
			Line:     lineNum,
			Column:   col,
			Match:    preview,
			Message:  msg,
			Article:  rule.Article,
		})
	}

	// Track covered spans so higher-specificity rules prevent double-counting
	type span struct{ start, end int }
	var covered []span
	overlaps := func(s, e int) bool {
		for _, c := range covered {
			if s < c.end && e > c.start {
				return true
			}
		}
		return false
	}

	// 1. Private key headers (LGPD015)
	for _, m := range FindPrivateKeyHeaders(line) {
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD015", m, "Bloco de chave privada PEM/PGP detectado no repositório.")
	}

	// 2. Payment gateway tokens (LGPD009)
	for _, m := range FindPaymentGatewayTokens(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD009", m, fmt.Sprintf("Token de API %s detectado em texto plano.", m.Note))
	}

	// 3. Messaging / communication tokens (LGPD014)
	for _, m := range FindMessagingTokens(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD014", m, fmt.Sprintf("Token de mensageria/e-mail %s detectado em texto plano.", m.Note))
	}

	// 4. Pix EMV & EVP keys (LGPD008)
	for _, m := range FindPix(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD008", m, fmt.Sprintf("%s detectado em texto plano.", m.Note))
	}

	// 5. Brazilian CNS / Cartão SUS — sensitive health data (LGPD010)
	for _, m := range FindCNS(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD010", m, "Cartão Nacional de Saúde (CNS/SUS) válido detectado — dado pessoal sensível de saúde.")
	}

	// 6. Credit & Debit Cards (LGPD003)
	for _, m := range FindCreditCards(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD003", m, "Cartão de crédito ou débito válido (IIN + Luhn) detectado em texto plano.")
	}

	// 7. CNPJ — numeric & 2026 alphanumeric (LGPD002)
	for _, m := range FindCNPJs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD002", m, "CNPJ válido detectado em texto plano.")
	}

	// 8. CNH (LGPD007) — evaluated before CPF on lines with CNH context
	for _, m := range FindCNHs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD007", m, "CNH brasileira válida detectada em texto plano.")
	}

	// 9. PIS/PASEP/NIS (LGPD011) — evaluated before CPF on lines with PIS mask/context
	for _, m := range FindPIS(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD011", m, "PIS/PASEP/NIS válido detectado em texto plano.")
	}

	// 10. Título de Eleitor (LGPD012)
	for _, m := range FindVoterIDs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD012", m, "Título de Eleitor brasileiro válido (TSE) detectado em texto plano.")
	}

	// 11. Bank account & Brazilian IBAN (LGPD013)
	for _, m := range FindBankAccounts(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD013", m, fmt.Sprintf("%s detectado em texto plano.", m.Note))
	}

	// 12. CPF (LGPD001)
	for _, m := range FindCPFs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD001", m, "CPF válido detectado em texto plano.")
	}

	// 13. Personal Email (LGPD004)
	for _, m := range FindEmails(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD004", m, "E-mail pessoal detectado em texto plano.")
	}

	// 14. Brazilian Phone (LGPD005)
	for _, m := range FindBRPhones(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		addFinding("LGPD005", m, "Telefone brasileiro detectado em texto plano.")
	}

	// 15. Sensitive data logging — single-line & multi-line (LGPD006)
	if opts.IncludeLogs {
		var logMatches []RawMatch
		if lt != nil {
			logMatches = lt.ScanLine(line)
		} else {
			logMatches = FindSensitiveLogs(line)
		}
		for _, m := range logMatches {
			addFinding("LGPD006", m, fmt.Sprintf("Possível log de dado sensível (%s).", m.Note))
		}
	}

	// 16. External AI / Observability PII sinks — single-line & multi-line (LGPD016)
	if opts.IncludeSinks {
		var sinkMatches []RawMatch
		if st != nil {
			sinkMatches = st.ScanLine(line)
		} else {
			sinkMatches = FindSensitiveExternalSinks(line)
		}
		for _, m := range sinkMatches {
			addFinding("LGPD016", m, fmt.Sprintf("Possível envio de dado sensível para serviço externo: %s.", m.Note))
		}
	}

	return findings
}

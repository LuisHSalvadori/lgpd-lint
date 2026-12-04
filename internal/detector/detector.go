package detector

import (
	"fmt"
	"strings"
)

// RawMatch represents a single raw match inside a line of text.
type RawMatch struct {
	Start int    // 0-based byte offset
	End   int    // 0-based byte offset (exclusive)
	Value string // Matched substring
	Note  string // Optional context (e.g. matched sensitive variable name)
}

// Options controls which rules run during scanning.
type Options struct {
	MinSeverity Severity
	IncludeLogs bool
}

// DefaultOptions returns standard scanning options.
func DefaultOptions() Options {
	return Options{
		MinSeverity: SeverityLow,
		IncludeLogs: true,
	}
}

// ScanLine runs all enabled LGPD detectors against a single line.
func ScanLine(file string, lineNum int, line string, opts Options) []Finding {
	// Allow explicit developer suppression on a line
	if strings.Contains(line, "lgpd-lint:ignore") {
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
			// Log findings show the function/variable pattern, not raw PII
			preview = m.Value
		}
		findings = append(findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			File:     file,
			Line:     lineNum,
			Column:   m.Start + 1,
			Match:    preview,
			Message:  msg,
			Article:  rule.Article,
		})
	}

	// Track covered spans for numeric IDs so a CNPJ isn't double-counted as a card/CPF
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

	for _, m := range FindCreditCards(line) {
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD003", m, "Cartão de crédito válido (Luhn) detectado em texto plano.")
	}

	for _, m := range FindCNPJs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD002", m, "CNPJ válido detectado em texto plano.")
	}

	for _, m := range FindCPFs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD001", m, "CPF válido detectado em texto plano.")
	}

	for _, m := range FindEmails(line) {
		addFinding("LGPD004", m, "E-mail pessoal detectado em texto plano.")
	}

	for _, m := range FindBRPhones(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		addFinding("LGPD005", m, "Telefone brasileiro detectado em texto plano.")
	}

	if opts.IncludeLogs {
		for _, m := range FindSensitiveLogs(line) {
			addFinding("LGPD006", m, fmt.Sprintf("Possível log de dado sensível (%s).", m.Note))
		}
	}

	return findings
}

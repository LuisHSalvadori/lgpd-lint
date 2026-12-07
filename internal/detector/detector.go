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

// ScanLine runs all enabled LGPD detectors against a standalone single line.
func ScanLine(file string, lineNum int, line string, opts Options) []Finding {
	return ScanLineWithTracker(file, lineNum, line, opts, nil)
}

// ScanLineWithTracker runs all enabled detectors on a line, optionally using a
// persistent LogTracker to catch multi-line log statements.
func ScanLineWithTracker(file string, lineNum int, line string, opts Options, lt *LogTracker) []Finding {
	// Allow explicit developer suppression on a line while still advancing multi-line log state
	if strings.Contains(line, "lgpd-lint:ignore") {
		if opts.IncludeLogs && lt != nil {
			lt.AdvanceOnly(line)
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

	for _, m := range FindBRGatewayTokens(line) {
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD009", m, fmt.Sprintf("Token de API %s detectado em texto plano.", m.Note))
	}

	for _, m := range FindPix(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD008", m, fmt.Sprintf("%s detectado em texto plano.", m.Note))
	}

	for _, m := range FindCreditCards(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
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

	for _, m := range FindCNHs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD007", m, "CNH brasileira válida detectada em texto plano.")
	}

	for _, m := range FindCPFs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD001", m, "CPF válido detectado em texto plano.")
	}

	for _, m := range FindEmails(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		covered = append(covered, span{m.Start, m.End})
		addFinding("LGPD004", m, "E-mail pessoal detectado em texto plano.")
	}

	for _, m := range FindBRPhones(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		addFinding("LGPD005", m, "Telefone brasileiro detectado em texto plano.")
	}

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

	return findings
}

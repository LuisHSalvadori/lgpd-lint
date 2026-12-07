package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
	"github.com/LuisHSalvadori/lgpd-lint/internal/scanner"
)

// FormatText writes a clean, human-readable terminal report, stripping ASCII
// control / ANSI escape characters to prevent terminal spoofing.
func FormatText(w io.Writer, res scanner.Result) error {
	if len(res.Findings) == 0 {
		_, err := fmt.Fprintf(w, "OK: nenhum risco LGPD encontrado (%d arquivo(s) verificado(s)).\n", res.FilesScanned)
		return err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "lgpd-lint: %d achado(s) em %d arquivo(s) verificado(s)\n\n", len(res.Findings), res.FilesScanned)

	counts := map[detector.Severity]int{}
	for _, f := range res.Findings {
		counts[f.Severity]++
		fmt.Fprintf(&b, "[%s] %s (%s)\n", strings.ToUpper(string(f.Severity)), f.RuleID, sanitizeTerminal(f.RuleName))
		fmt.Fprintf(&b, "  Local:  %s:%d:%d\n", sanitizeTerminal(f.File), f.Line, f.Column)
		fmt.Fprintf(&b, "  Trecho: %s\n", sanitizeTerminal(f.Match))
		fmt.Fprintf(&b, "  Aviso:  %s (%s)\n\n", sanitizeTerminal(f.Message), sanitizeTerminal(f.Article))
	}

	fmt.Fprintf(&b, "Resumo: critical=%d high=%d medium=%d low=%d\n",
		counts[detector.SeverityCritical],
		counts[detector.SeverityHigh],
		counts[detector.SeverityMedium],
		counts[detector.SeverityLow],
	)

	_, err := io.WriteString(w, b.String())
	return err
}

func sanitizeTerminal(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// FormatJSON writes the scan result as pretty-printed JSON (always emitting [] for empty findings).
func FormatJSON(w io.Writer, res scanner.Result) error {
	if res.Findings == nil {
		res.Findings = []detector.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

// SARIF 2.1.0 structs compatible with GitHub Code Scanning.
type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	ShortDescription     sarifMessage    `json:"shortDescription"`
	FullDescription      sarifMessage    `json:"fullDescription"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
	Properties           sarifRuleProps  `json:"properties"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	SecuritySeverity string   `json:"security-severity"`
	Tags             []string `json:"tags"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex *int            `json:"ruleIndex,omitempty"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

// FormatSARIF writes a SARIF 2.1.0 report for GitHub Code Scanning integration.
func FormatSARIF(w io.Writer, version string, res scanner.Result) error {
	rules := make([]sarifRule, 0, len(detector.Rules))
	for _, r := range detector.Rules {
		rules = append(rules, sarifRule{
			ID:               r.ID,
			Name:             r.Identifier,
			ShortDescription: sarifMessage{Text: r.Name},
			FullDescription:  sarifMessage{Text: r.Description + " (" + r.Article + ")"},
			DefaultConfiguration: sarifRuleConfig{
				Level: sarifLevel(r.Severity),
			},
			Properties: sarifRuleProps{
				SecuritySeverity: r.SecuritySeverity,
				Tags:             []string{"security", "privacy", "lgpd"},
			},
		})
	}

	results := make([]sarifResult, 0, len(res.Findings))
	for _, f := range res.Findings {
		var ruleIdx *int
		if idx := detector.RuleIndexByID(f.RuleID); idx >= 0 {
			i := idx
			ruleIdx = &i
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		col := f.Column
		if col < 1 {
			col = 1
		}
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: ruleIdx,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: fmt.Sprintf("%s [%s] (%s)", f.Message, f.Match, f.Article)},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: encodeSARIFURI(f.File)},
						Region: sarifRegion{
							StartLine:   line,
							StartColumn: col,
						},
					},
				},
			},
		})
	}

	doc := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "lgpd-lint",
						InformationURI: "https://github.com/LuisHSalvadori/lgpd-lint",
						Version:        version,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// encodeSARIFURI converts a file path to a forward-slash, RFC 3986 percent-encoded relative URI.
func encodeSARIFURI(p string) string {
	normalized := strings.ReplaceAll(p, `\`, "/")
	normalized = strings.TrimPrefix(normalized, "./")
	parts := strings.Split(normalized, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

func sarifLevel(s detector.Severity) string {
	switch s {
	case detector.SeverityCritical, detector.SeverityHigh:
		return "error"
	case detector.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

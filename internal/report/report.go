package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
	"github.com/LuisHSalvadori/lgpd-lint/internal/scanner"
)

// FormatText writes a clean, human-readable terminal report.
func FormatText(w io.Writer, res scanner.Result) error {
	if len(res.Findings) == 0 {
		_, err := fmt.Fprintf(w, "OK: nenhum risco LGPD encontrado (%d arquivos verificados).\n", res.FilesScanned)
		return err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "lgpd-lint: %d achado(s) em %d arquivo(s) verificado(s)\n\n", len(res.Findings), res.FilesScanned)

	counts := map[detector.Severity]int{}
	for _, f := range res.Findings {
		counts[f.Severity]++
		fmt.Fprintf(&b, "[%s] %s (%s)\n", strings.ToUpper(string(f.Severity)), f.RuleID, f.RuleName)
		fmt.Fprintf(&b, "  Local:  %s:%d:%d\n", f.File, f.Line, f.Column)
		fmt.Fprintf(&b, "  Trecho: %s\n", f.Match)
		fmt.Fprintf(&b, "  Aviso:  %s (%s)\n\n", f.Message, f.Article)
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

// FormatJSON writes the scan result as pretty-printed JSON.
func FormatJSON(w io.Writer, res scanner.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

// SARIF 2.1.0 minimal structs compatible with GitHub Code Scanning.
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
	ID               string       `json:"id"`
	Name             string       `json:"name"`
	ShortDescription sarifMessage `json:"shortDescription"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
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
			Name:             r.Name,
			ShortDescription: sarifMessage{Text: r.Description + " (" + r.Article + ")"},
		})
	}

	results := make([]sarifResult, 0, len(res.Findings))
	for _, f := range res.Findings {
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: fmt.Sprintf("%s [%s] (%s)", f.Message, f.Match, f.Article)},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: f.File},
						Region: sarifRegion{
							StartLine:   f.Line,
							StartColumn: f.Column,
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

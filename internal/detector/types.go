package detector

import "strings"

// Severity indicates how critical an LGPD finding is.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// SeverityRank returns an integer rank so severities can be compared.
func SeverityRank(s Severity) int {
	switch strings.ToLower(string(s)) {
	case string(SeverityLow):
		return 1
	case string(SeverityMedium):
		return 2
	case string(SeverityHigh):
		return 3
	case string(SeverityCritical):
		return 4
	default:
		return 0
	}
}

// ParseSeverity parses a severity string (case-insensitive).
func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low", "baixo":
		return SeverityLow, true
	case "medium", "medio", "médio":
		return SeverityMedium, true
	case "high", "alto":
		return SeverityHigh, true
	case "critical", "critico", "crítico":
		return SeverityCritical, true
	default:
		return "", false
	}
}

// Rule describes a single LGPD detection rule.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	Article     string   `json:"article"`
}

// Finding represents a detected LGPD risk in a file.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Match    string   `json:"match"` // Redacted preview of the match (never leaks full raw PII)
	Message  string   `json:"message"`
	Article  string   `json:"article"`
}

// Rules is the catalog of all built-in LGPD detection rules.
var Rules = []Rule{
	{
		ID:          "LGPD001",
		Name:        "CPF Exposto",
		Severity:    SeverityHigh,
		Description: "Número de CPF válido encontrado em texto plano.",
		Article:     "LGPD Art. 5º, I e Art. 46",
	},
	{
		ID:          "LGPD002",
		Name:        "CNPJ Exposto",
		Severity:    SeverityMedium,
		Description: "Número de CNPJ válido encontrado em texto plano.",
		Article:     "LGPD Art. 46 (Segurança de Dados)",
	},
	{
		ID:          "LGPD003",
		Name:        "Cartão de Crédito Exposto",
		Severity:    SeverityCritical,
		Description: "Número de cartão de crédito válido (Luhn) encontrado em texto plano.",
		Article:     "LGPD Art. 46 e PCI-DSS",
	},
	{
		ID:          "LGPD004",
		Name:        "E-mail Pessoal Exposto",
		Severity:    SeverityLow,
		Description: "Endereço de e-mail potencialmente pessoal encontrado em texto plano.",
		Article:     "LGPD Art. 5º, I",
	},
	{
		ID:          "LGPD005",
		Name:        "Telefone Brasileiro Exposto",
		Severity:    SeverityLow,
		Description: "Número de telefone/celular brasileiro encontrado em texto plano.",
		Article:     "LGPD Art. 5º, I",
	},
	{
		ID:          "LGPD006",
		Name:        "Log de Dado Sensível",
		Severity:    SeverityHigh,
		Description: "Possível impressão de dado pessoal ou credencial em log de aplicação.",
		Article:     "LGPD Art. 6º, III (Necessidade) e Art. 46",
	},
	{
		ID:          "LGPD007",
		Name:        "CNH Exposta",
		Severity:    SeverityHigh,
		Description: "Número de CNH brasileira válido encontrado em contexto de habilitação.",
		Article:     "LGPD Art. 5º, I e Art. 46",
	},
	{
		ID:          "LGPD008",
		Name:        "Chave ou Payload Pix Exposto",
		Severity:    SeverityMedium,
		Description: "Payload Pix EMV (Copia e Cola) ou chave aleatória Pix exposta.",
		Article:     "LGPD Art. 5º, I e Art. 46",
	},
	{
		ID:          "LGPD009",
		Name:        "Token de Gateway BR Exposto",
		Severity:    SeverityCritical,
		Description: "Chave de API/token de gateway de pagamento brasileiro (Mercado Pago, Asaas, Pagar.me) exposto.",
		Article:     "LGPD Art. 46 (Segurança de Dados)",
	},
}

// RuleByID returns the rule metadata for a given ID.
func RuleByID(id string) Rule {
	for _, r := range Rules {
		if r.ID == id {
			return r
		}
	}
	return Rule{ID: id}
}

// RedactPreview returns a safe, partially masked preview so reports never leak full PII.
func RedactPreview(raw string) string {
	n := len(raw)
	if n <= 4 {
		return strings.Repeat("*", n)
	}
	if n <= 8 {
		return raw[:2] + strings.Repeat("*", n-4) + raw[n-2:]
	}
	if n > 24 {
		return raw[:6] + "..." + strings.Repeat("*", 6) + "..." + raw[n-4:]
	}
	return raw[:3] + strings.Repeat("*", n-5) + raw[n-2:]
}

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
	ID               string   `json:"id"`
	Identifier       string   `json:"identifier"` // SARIF 2.1.0 identifier (no spaces)
	Name             string   `json:"name"`
	Severity         Severity `json:"severity"`
	SecuritySeverity string   `json:"security_severity"` // CVSS-like 0.0-10.0 score for GitHub Code Scanning
	Description      string   `json:"description"`
	Article          string   `json:"article"`
}

// Finding represents a detected LGPD risk in a file.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	RuleName    string   `json:"rule_name"`
	Severity    Severity `json:"severity"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Column      int      `json:"column"` // 1-based Unicode character column
	Match       string   `json:"match"`  // Redacted preview (never leaks raw PII)
	Message     string   `json:"message"`
	Article     string   `json:"article"`
	ContextHash string   `json:"-"` // Internal SHA-256 of normalized line (never serialized; used for baseline)
}

// Rules is the catalog of all built-in LGPD detection rules aligned with
// Lei nº 13.709/2018 (LGPD), IN RFB nº 2.229/2024 (CNPJ Alfanumérico),
// and Resolução CD/ANPD nº 15/2024 (RCIS).
var Rules = []Rule{
	{
		ID:               "LGPD001",
		Identifier:       "ExposedBrazilianCPF",
		Name:             "CPF Exposto",
		Severity:         SeverityHigh,
		SecuritySeverity: "7.5",
		Description:      "Número de CPF válido encontrado em texto plano.",
		Article:          "LGPD Art. 5º, I e Art. 46",
	},
	{
		ID:               "LGPD002",
		Identifier:       "ExposedBrazilianCNPJ",
		Name:             "CNPJ Exposto",
		Severity:         SeverityMedium,
		SecuritySeverity: "5.0",
		Description:      "Número de CNPJ (numérico ou alfanumérico 2026) válido encontrado em texto plano.",
		Article:          "LGPD Art. 46 e IN RFB nº 2.229/2024",
	},
	{
		ID:               "LGPD003",
		Identifier:       "ExposedPaymentCard",
		Name:             "Cartão de Crédito ou Débito Exposto",
		Severity:         SeverityCritical,
		SecuritySeverity: "9.1",
		Description:      "Número de cartão de crédito/débito válido (IIN + Luhn) encontrado em texto plano.",
		Article:          "LGPD Art. 46, Resolução CD/ANPD nº 15/2024 e PCI-DSS",
	},
	{
		ID:               "LGPD004",
		Identifier:       "ExposedPersonalEmail",
		Name:             "E-mail Pessoal Exposto",
		Severity:         SeverityLow,
		SecuritySeverity: "3.1",
		Description:      "Endereço de e-mail potencialmente pessoal encontrado em texto plano.",
		Article:          "LGPD Art. 5º, I",
	},
	{
		ID:               "LGPD005",
		Identifier:       "ExposedBrazilianPhone",
		Name:             "Telefone Brasileiro Exposto",
		Severity:         SeverityLow,
		SecuritySeverity: "3.1",
		Description:      "Número de telefone/celular brasileiro encontrado em texto plano.",
		Article:          "LGPD Art. 5º, I",
	},
	{
		ID:               "LGPD006",
		Identifier:       "SensitiveDataLogging",
		Name:             "Log de Dado Sensível",
		Severity:         SeverityHigh,
		SecuritySeverity: "7.5",
		Description:      "Possível impressão de dado pessoal, sensível ou credencial em log de aplicação.",
		Article:          "LGPD Art. 5º, II, Art. 6º, III e Art. 46",
	},
	{
		ID:               "LGPD007",
		Identifier:       "ExposedBrazilianCNH",
		Name:             "CNH Exposta",
		Severity:         SeverityHigh,
		SecuritySeverity: "7.5",
		Description:      "Número de CNH brasileira válido encontrado em contexto de habilitação.",
		Article:          "LGPD Art. 5º, I e Art. 46",
	},
	{
		ID:               "LGPD008",
		Identifier:       "ExposedPixKeyOrPayload",
		Name:             "Chave ou Payload Pix Exposto",
		Severity:         SeverityMedium,
		SecuritySeverity: "5.5",
		Description:      "Payload Pix EMV (Copia e Cola) ou chave aleatória Pix exposta.",
		Article:          "LGPD Art. 5º, I, Art. 46 e Resolução CD/ANPD nº 15/2024",
	},
	{
		ID:               "LGPD009",
		Identifier:       "ExposedPaymentGatewayToken",
		Name:             "Token de Gateway de Pagamento Exposto",
		Severity:         SeverityCritical,
		SecuritySeverity: "9.8",
		Description:      "Chave de API/token de gateway de pagamento (Stripe, Mercado Pago, Asaas, Pagar.me, PayPal, NuPay, Efí, AbacatePay, PagBank, etc.) exposto.",
		Article:          "LGPD Art. 46 e Resolução CD/ANPD nº 15/2024",
	},
	{
		ID:               "LGPD010",
		Identifier:       "ExposedBrazilianCNS",
		Name:             "Cartão Nacional de Saúde (CNS/SUS) Exposto",
		Severity:         SeverityCritical,
		SecuritySeverity: "9.0",
		Description:      "Número de CNS (Cartão SUS) válido encontrado em texto plano — dado pessoal sensível de saúde.",
		Article:          "LGPD Art. 5º, II (Dado Sensível), Art. 11 e Resolução CD/ANPD nº 15/2024",
	},
	{
		ID:               "LGPD011",
		Identifier:       "ExposedBrazilianPIS",
		Name:             "PIS/PASEP/NIS Exposto",
		Severity:         SeverityHigh,
		SecuritySeverity: "7.5",
		Description:      "Número de PIS/PASEP/NIS/NIT válido encontrado em texto plano.",
		Article:          "LGPD Art. 5º, I e Art. 46",
	},
	{
		ID:               "LGPD012",
		Identifier:       "ExposedBrazilianVoterID",
		Name:             "Título de Eleitor Exposto",
		Severity:         SeverityHigh,
		SecuritySeverity: "7.5",
		Description:      "Número de Título de Eleitor brasileiro válido (TSE) encontrado em texto plano.",
		Article:          "LGPD Art. 5º, I e Art. 46",
	},
	{
		ID:               "LGPD013",
		Identifier:       "ExposedBrazilianBankAccount",
		Name:             "Conta Bancária ou IBAN Brasileiro Exposto",
		Severity:         SeverityHigh,
		SecuritySeverity: "7.8",
		Description:      "IBAN brasileiro válido (Mod-97) ou combinação de agência e conta bancária exposta.",
		Article:          "LGPD Art. 46 e Resolução CD/ANPD nº 15/2024",
	},
	{
		ID:               "LGPD014",
		Identifier:       "ExposedMessagingAPIToken",
		Name:             "Token de Mensageria/Comunicação Exposto",
		Severity:         SeverityCritical,
		SecuritySeverity: "9.2",
		Description:      "Token de API de mensageria/e-mail (WhatsApp/Meta, Z-API, Evolution API, SendGrid, Resend, Twilio, Telegram) exposto.",
		Article:          "LGPD Art. 46 e Resolução CD/ANPD nº 15/2024",
	},
	{
		ID:               "LGPD015",
		Identifier:       "ExposedPrivateKeyOrCertificate",
		Name:             "Chave Privada ou Certificado Digital A1 Exposto",
		Severity:         SeverityCritical,
		SecuritySeverity: "9.8",
		Description:      "Chave privada PEM/PGP ou arquivo de certificado digital ICP-Brasil A1 (.pfx/.p12) exposto no repositório.",
		Article:          "LGPD Art. 46 e Resolução CD/ANPD nº 15/2024",
	},
	{
		ID:               "LGPD016",
		Identifier:       "SensitiveDataExternalSink",
		Name:             "Envio de Dado Sensível para Serviço Externo (IA/Observabilidade)",
		Severity:         SeverityHigh,
		SecuritySeverity: "8.2",
		Description:      "Possível envio de dado pessoal, sensível ou credencial para SDK externo de IA/LLM (OpenAI, Anthropic, Gemini, LangChain) ou observabilidade (Sentry, Datadog, Bugsnag, NewRelic).",
		Article:          "LGPD Art. 6º, III, Art. 33 e Resolução CD/ANPD nº 19/2024",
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

// RuleIndexByID returns the 0-based index of a rule in Rules (or -1 if not found).
func RuleIndexByID(id string) int {
	for i, r := range Rules {
		if r.ID == id {
			return i
		}
	}
	return -1
}

// RedactPreview returns a safe, UTF-8 rune-aware partially masked preview
// so reports never leak full PII or split multi-byte characters.
func RedactPreview(raw string) string {
	runes := []rune(raw)
	n := len(runes)
	if n <= 6 {
		return strings.Repeat("*", n)
	}
	if n <= 12 {
		return string(runes[:1]) + strings.Repeat("*", n-2) + string(runes[n-1:])
	}
	return string(runes[:2]) + strings.Repeat("*", 6) + string(runes[n-2:])
}

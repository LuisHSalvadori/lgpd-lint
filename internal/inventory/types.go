package inventory

import (
	"strings"
	"unicode"
)

// Category classifies a mapped field under the LGPD.
type Category string

const (
	CategoryCommon    Category = "Dado Pessoal Comum"
	CategorySensitive Category = "Dado Pessoal Sensível"
	CategoryMinor     Category = "Criança/Adolescente"
	CategoryFinancial Category = "Financeiro / Autenticação"
)

// RCISRisk indicates the incident severity tier under Resolução CD/ANPD nº 15/2024.
type RCISRisk string

const (
	RiskLow      RCISRisk = "baixo"
	RiskMedium   RCISRisk = "medio"
	RiskHigh     RCISRisk = "alto"
	RiskCritical RCISRisk = "critico"
)

// RiskRank returns a numeric ordering for comparing RCISRisk levels.
func RiskRank(r RCISRisk) int {
	switch strings.ToLower(string(r)) {
	case "baixo", "low":
		return 1
	case "medio", "médio", "medium":
		return 2
	case "alto", "high":
		return 3
	case "critico", "crítico", "critical":
		return 4
	default:
		return 0
	}
}

// ParseRisk parses a PT-BR or EN risk string.
func ParseRisk(s string) (RCISRisk, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "baixo", "low":
		return RiskLow, true
	case "medio", "médio", "medium":
		return RiskMedium, true
	case "alto", "high":
		return RiskHigh, true
	case "critico", "crítico", "critical":
		return RiskCritical, true
	default:
		return "", false
	}
}

// FieldMapping represents one personal-data field discovered in a schema or model.
type FieldMapping struct {
	File         string   `json:"file"`
	Line         int      `json:"line"`
	Source       string   `json:"source"` // SQL, Prisma, Go, TypeScript, Python
	Entity       string   `json:"entity"`
	Field        string   `json:"field"`
	FieldType    string   `json:"field_type"`
	Category     Category `json:"category"`
	SubCategory  string   `json:"sub_category,omitempty"`
	Article      string   `json:"article"`
	Risk         RCISRisk `json:"rcis_risk"`
	RequiresRIPD bool     `json:"requires_ripd"`
	Action       string   `json:"recommended_action"`
}

// EntitySummary aggregates mapped fields for one table/model/struct.
type EntitySummary struct {
	Entity       string   `json:"entity"`
	File         string   `json:"file"`
	Source       string   `json:"source"`
	FieldCount   int      `json:"field_count"`
	HighestRisk  RCISRisk `json:"highest_risk"`
	RequiresRIPD bool     `json:"requires_ripd"`
	RIPDReason   string   `json:"ripd_reason,omitempty"`
}

// ExternalTracker represents a third-party analytics, ads, session replay, telemetry, or CRM
// operator detected in web/frontend source code (LGPD Art. 6º VI, Art. 7º I, Art. 33 / Res. CD/ANPD nº 19/2024).
type ExternalTracker struct {
	File                  string   `json:"file"`
	Line                  int      `json:"line"`
	Provider              string   `json:"provider"`
	Category              string   `json:"category"`
	InternationalTransfer bool     `json:"international_transfer"`
	DataCollected         string   `json:"data_collected"`
	Article               string   `json:"article"`
	Risk                  RCISRisk `json:"rcis_risk"`
	Action                string   `json:"recommended_action"`
}

// Summary holds executive-level counts for the ROPA/RIPD report.
type Summary struct {
	FilesAnalyzed              int  `json:"files_analyzed"`
	EntitiesCount              int  `json:"entities_count"`
	FieldsCount                int  `json:"fields_count"`
	CommonCount                int  `json:"common_count"`
	SensitiveCount             int  `json:"sensitive_count"`
	MinorCount                 int  `json:"minor_count"`
	FinancialCount             int  `json:"financial_count"`
	CriticalCount              int  `json:"critical_count"`
	HighCount                  int  `json:"high_count"`
	MediumCount                int  `json:"medium_count"`
	LowCount                   int  `json:"low_count"`
	RIPDEntities               int  `json:"ripd_entities"`
	RIPDRecommended            bool `json:"ripd_recommended"`
	TrackersCount              int  `json:"trackers_count"`
	InternationalTransferCount int  `json:"international_transfer_count"`
}

// Report is the top-level output of `lgpd-lint inventory`.
type Report struct {
	SchemaVersion string            `json:"schema_version"`
	GeneratedAt   string            `json:"generated_at"`
	Root          string            `json:"root"`
	Summary       Summary           `json:"summary"`
	Entities      []EntitySummary   `json:"entities"`
	Fields        []FieldMapping    `json:"fields"`
	Trackers      []ExternalTracker `json:"trackers"`
}

// Options configures `Scan`.
type Options struct {
	IncludeTests bool
	MinRisk      RCISRisk
}

type fieldClass struct {
	category     Category
	subCategory  string
	article      string
	risk         RCISRisk
	requiresRIPD bool
	action       string
	priority     int
}

// ClassifyField inspects a schema/model field name and type and returns its LGPD classification.
func ClassifyField(fieldName, fieldType string) (fieldClass, bool) {
	tokens := tokenizeIdent(fieldName)
	if len(tokens) == 0 {
		return fieldClass{}, false
	}

	joined := strings.Join(tokens, "_")
	tokSet := make(map[string]bool, len(tokens))
	for _, t := range tokens {
		tokSet[t] = true
	}

	// Allow explicit minor/sensitive boolean flags (e.g. menor_idade BOOLEAN, is_minor) before generic bool skip,
	// while still rejecting surrogate FKs (_id), audit timestamps (_at/_timestamp), and state suffixes.
	lastTok := tokens[len(tokens)-1]
	if matchesAnyPhrase(joined, tokSet, []string{
		"menor_idade", "is_minor", "responsavel_legal", "guardian", "certidao_nascimento",
		"nome_mae", "nome_pai", "mother_name", "father_name",
	}) && !isStateSuffix(lastTok) && lastTok != "id" && lastTok != "at" && lastTok != "timestamp" {
		return fieldClass{
			category:     CategoryMinor,
			subCategory:  "Menor de Idade",
			article:      "LGPD Art. 14",
			risk:         RiskHigh,
			requiresRIPD: true,
			action:       "Validar consentimento específico do responsável legal (Art. 14 §1º) e retenção mínima.",
		}, true
	}

	// Negative filters: skip boolean state flags, audit timestamps, and generic surrogate foreign keys
	if isIgnoredField(tokens, fieldType) {
		return fieldClass{}, false
	}

	// 1. Sensitive Health Data (Art. 5º II & Art. 11) — CRITICAL, triggers RIPD
	if matchesAnyPhrase(joined, tokSet, []string{
		"cns", "cartao_sus", "cid10", "cid_10", "diagnostico", "prontuario",
		"anamnese", "saude", "medicamento", "alergia", "tipo_sanguineo", "laudo_medico", "doenca",
	}) {
		return fieldClass{
			category:     CategorySensitive,
			subCategory:  "Saúde",
			article:      "LGPD Art. 5º, II e Art. 11",
			risk:         RiskCritical,
			requiresRIPD: true,
			action:       "Criptografia em repouso (KMS/AES-256), RBAC estrito e incluir no RIPD (Art. 38).",
			priority:     100,
		}, true
	}

	// 2. Sensitive Biometric / Genetic Data (Art. 5º II & Art. 11) — CRITICAL, triggers RIPD
	isNonBiometricFingerprint := tokSet["fingerprint"] &&
		(tokSet["cert"] || tokSet["certificate"] || tokSet["ssh"] || tokSet["key"] || tokSet["file"] ||
			tokSet["asset"] || tokSet["build"] || tokSet["device"] || tokSet["browser"] || tokSet["tls"] || tokSet["ssl"])
	if !isNonBiometricFingerprint && matchesAnyPhrase(joined, tokSet, []string{
		"biometria", "biometric", "facial_template", "reconhecimento_facial",
		"impressao_digital", "fingerprint", "iris_scan", "genetica", "dna",
	}) {
		return fieldClass{
			category:     CategorySensitive,
			subCategory:  "Biometria/Genética",
			article:      "LGPD Art. 5º, II e Art. 11",
			risk:         RiskCritical,
			requiresRIPD: true,
			action:       "Armazenar apenas template irreversível; proibir dado biométrico bruto sem base específica.",
			priority:     100,
		}, true
	}

	// 3. Other Sensitive Personal Data (Art. 5º II) — HIGH, triggers RIPD
	if matchesAnyPhrase(joined, tokSet, []string{
		"religiao", "crenca", "etnia", "raca", "orientacao_sexual",
		"filiacao_sindical", "sindicato", "opiniao_politica", "partido_politico",
	}) {
		return fieldClass{
			category:     CategorySensitive,
			subCategory:  "Origem/Convicção",
			article:      "LGPD Art. 5º, II e Art. 11",
			risk:         RiskHigh,
			requiresRIPD: true,
			action:       "Avaliar necessidade (Art. 6º III); anonimizar para fins estatísticos e incluir no RIPD.",
			priority:     95,
		}, true
	}

	// 4. Payment Cards & CVV (PCI-DSS + RCIS) — CRITICAL
	if matchesAnyPhrase(joined, tokSet, []string{
		"numero_cartao", "card_number", "credit_card", "debit_card", "cartao_credito",
		"cartao_debito", "cvv", "cvc", "validade_cartao", "card_expiry",
	}) {
		return fieldClass{
			category:    CategoryFinancial,
			subCategory: "Cartão de Pagamento",
			article:     "LGPD Art. 46, Res. CD/ANPD nº 15/2024 e PCI-DSS",
			risk:        RiskCritical,
			action:      "Nunca persistir CVV/CVC; tokenizar cartão via gateway PCI-DSS e mascarar em logs.",
			priority:    85,
		}, true
	}

	// 5. Authentication / Credentials (RCIS Res. 15/2024)
	if matchesAnyPhrase(joined, tokSet, []string{
		"senha", "password", "passwd", "mfa_secret", "totp_secret", "recovery_token", "refresh_token",
	}) {
		risk := RiskCritical
		action := "Usar Argon2id/bcrypt com salt único; jamais armazenar em texto plano ou imprimir em logs."
		if tokSet["hash"] || tokSet["digest"] {
			risk = RiskHigh
			action = "Garantir hash forte (Argon2id/bcrypt) e excluir de serializações JSON e logs."
		}
		return fieldClass{
			category:    CategoryFinancial,
			subCategory: "Autenticação",
			article:     "LGPD Art. 46 e Res. CD/ANPD nº 15/2024",
			risk:        risk,
			action:      action,
			priority:    80,
		}, true
	}

	// 6. Banking & Income Data (RCIS Res. 15/2024) — HIGH
	if matchesAnyPhrase(joined, tokSet, []string{
		"conta_bancaria", "conta_corrente", "conta_poupanca", "agencia_bancaria",
		"iban", "chave_pix", "pix_key", "salario", "renda_mensal", "score_credito",
	}) {
		return fieldClass{
			category:    CategoryFinancial,
			subCategory: "Dados Bancários/Financeiros",
			article:     "LGPD Art. 5º, I, Art. 46 e Res. CD/ANPD nº 15/2024",
			risk:        RiskHigh,
			action:      "Criptografia em repouso, mascaramento em exports (`lgpd-lint mask`) e trilha de auditoria.",
			priority:    75,
		}, true
	}

	// 7. Brazilian Official Government IDs (Art. 5º I & Art. 46) — HIGH
	isCloudRG := tokSet["rg"] && (tokSet["azure"] || tokSet["aws"] || tokSet["gcp"] || tokSet["cloud"] || tokSet["resource"])
	if matchesAnyPhrase(joined, tokSet, []string{
		"cpf", "registro_geral", "cnh", "pis", "pasep", "nis", "nit",
		"titulo_eleitor", "passaporte", "passport", "ctps",
	}) || (!isCloudRG && tokSet["rg"]) {
		return fieldClass{
			category:    CategoryCommon,
			subCategory: "Documento Oficial",
			article:     "LGPD Art. 5º, I e Art. 46",
			risk:        RiskHigh,
			action:      "Criptografia em repouso, mascaramento em logs (`lgpd-lint mask`) e minimização na coleta.",
			priority:    70,
		}, true
	}

	// 8. Personal Address, Birthdate, Location (Art. 5º I) — MEDIUM
	if matchesAnyPhrase(joined, tokSet, []string{
		"data_nascimento", "dt_nascimento", "birth_date", "birthdate", "date_of_birth", "born_at", "nascido_em",
		"endereco", "logradouro", "cep", "zip_code", "postal_code", "bairro",
		"geolocalizacao", "latitude", "longitude", "placa_veiculo", "renavam",
	}) {
		return fieldClass{
			category:    CategoryCommon,
			subCategory: "Localização/Perfil",
			article:     "LGPD Art. 5º, I e Art. 6º, III",
			risk:        RiskMedium,
			action:      "Definir prazo de retenção/descarte (Art. 15/16) e pseudonimizar em ambientes de teste.",
			priority:    50,
		}, true
	}

	// 9. Contact, Name & Online Identifiers (Art. 5º I) — LOW
	if matchesAnyPhrase(joined, tokSet, []string{
		"nome_completo", "full_name", "first_name", "last_name", "sobrenome",
		"email", "e_mail", "telefone", "celular", "phone", "mobile", "whatsapp",
		"ip_address", "client_ip", "user_ip", "cnpj",
	}) {
		article := "LGPD Art. 5º, I"
		if tokSet["cnpj"] {
			article = "LGPD Art. 5º, I (MEI/EI) e IN RFB nº 2.229/2024"
		}
		return fieldClass{
			category:    CategoryCommon,
			subCategory: "Contato/Identificação",
			article:     article,
			risk:        RiskLow,
			action:      "Aplicar política de retenção (Art. 15/16) e mascaramento parcial em relatórios/logs.",
			priority:    30,
		}, true
	}

	return fieldClass{}, false
}

func matchesAnyPhrase(joined string, tokSet map[string]bool, phrases []string) bool {
	for _, p := range phrases {
		if strings.Contains(p, "_") {
			if joined == p || strings.HasPrefix(joined, p+"_") || strings.HasSuffix(joined, "_"+p) || strings.Contains(joined, "_"+p+"_") {
				return true
			}
		} else if tokSet[p] {
			return true
		}
	}
	return false
}

func isStateSuffix(last string) bool {
	switch last {
	case "verified", "confirmed", "valid", "enabled", "approved", "flag", "count",
		"attempts", "policy", "subject", "template", "format", "mask", "provider",
		"length", "min", "max":
		return true
	}
	return false
}

func isIgnoredField(tokens []string, fieldType string) bool {
	last := tokens[len(tokens)-1]
	first := tokens[0]
	joined := strings.Join(tokens, "_")
	typeLower := strings.ToLower(fieldType)

	// Skip boolean state flags (unless explicitly a sensitive attribute)
	if strings.Contains(typeLower, "bool") {
		return true
	}
	if first == "is" || first == "has" || first == "can" || first == "allow" || first == "enable" {
		return true
	}
	// Preserve biometric templates (e.g. facial_template, biometric_template) while filtering email/message templates
	if isStateSuffix(last) && !(last == "template" && (toksContain(tokens, "facial") || toksContain(tokens, "biometric") || toksContain(tokens, "biometria"))) {
		return true
	}

	// Skip audit timestamps (keeping genuine birthdate fields like born_at / nascido_em)
	if joined != "born_at" && joined != "nascido_em" {
		if last == "at" || last == "timestamp" {
			return true
		}
		if (strings.Contains(typeLower, "time") || strings.Contains(typeLower, "date")) &&
			(last == "em" || first == "created" || first == "updated" || first == "deleted") {
			return true
		}
	}

	// Skip generic surrogate foreign keys (e.g. user_id, client_id) while keeping real doc IDs (cpf_id, passport_id, cns_id)
	if last == "id" && len(tokens) >= 2 {
		prev := tokens[len(tokens)-2]
		if prev != "cpf" && prev != "cns" && prev != "passport" && prev != "passaporte" && prev != "rg" && prev != "cnh" {
			return true
		}
	}

	return false
}

func toksContain(tokens []string, target string) bool {
	for _, t := range tokens {
		if t == target {
			return true
		}
	}
	return false
}

// tokenizeIdent splits camelCase, PascalCase, snake_case, kebab-case, and letter->digit boundaries
// (e.g. "telefone1" -> ["telefone", "1"]) into normalized ASCII lowercase tokens.
func tokenizeIdent(ident string) []string {
	runes := []rune(ident)
	var tokens []string
	var cur []rune

	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, normalizeASCII(string(cur)))
			cur = cur[:0]
		}
	}

	for i, r := range runes {
		if r == '_' || r == '-' || r == ' ' || r == '.' || r == '/' {
			flush()
			continue
		}
		if len(cur) > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsUpper(r) && (unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower)) {
				flush()
			} else if unicode.IsDigit(r) && unicode.IsLetter(prev) {
				// Keep "cid10" intact, split trailing index digits like "telefone1", "cpf2"
				if strings.ToLower(string(cur)) != "cid" {
					flush()
				}
			}
		}
		cur = append(cur, unicode.ToLower(r))
	}
	flush()
	return tokens
}

var asciiReplacer = strings.NewReplacer(
	"á", "a", "à", "a", "â", "a", "ã", "a", "ä", "a",
	"é", "e", "è", "e", "ê", "e", "ë", "e",
	"í", "i", "ì", "i", "î", "i", "ï", "i",
	"ó", "o", "ò", "o", "ô", "o", "õ", "o", "ö", "o",
	"ú", "u", "ù", "u", "û", "u", "ü", "u",
	"ç", "c", "ñ", "n",
)

func normalizeASCII(s string) string {
	return asciiReplacer.Replace(strings.ToLower(s))
}

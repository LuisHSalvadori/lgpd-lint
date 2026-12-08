package detector

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// CNS (Cartão Nacional de Saúde / SUS): 15 digits formatted or continuous
	cnsFormattedRegex = regexp.MustCompile(`[12789]\d{2}\s\d{4}\s\d{4}\s\d{4}`)
	cnsRawRegex       = regexp.MustCompile(`[12789]\d{14}`)
	cnsContextRegex   = regexp.MustCompile(`(?i)(?:cns|sus|cartao sus|cartão sus|datasus|prontuario|prontuário|paciente|saude|saúde)`)

	// PIS / PASEP / NIS / NIT: unique format XXX.XXXXX.XX-X or 11 digits with local context
	pisFormattedRegex = regexp.MustCompile(`\d{3}\.\d{5}\.\d{2}-\d`)
	pisRawRegex       = regexp.MustCompile(`\d{11}`)
	pisContextRegex   = regexp.MustCompile(`(?i)(?:pis|pasep|nis|nit|esocial|fgts|inss|ctps)`)

	// Título de Eleitor: 12 digits formatted with consistent separators (XXXX XXXX XXXX or XXXX.XXXX.XXXX) or raw with local context
	voterFormattedRegex = regexp.MustCompile(`(?:\d{4} \d{4} \d{4}|\d{4}\.\d{4}\.\d{4})`)
	voterRawRegex       = regexp.MustCompile(`\d{12}`)
	voterContextRegex   = regexp.MustCompile(`(?i)(?:titulo|título|eleitor|titulo eleitor|título eleitor|tse|zona eleitoral|secao eleitoral|seção eleitoral)`)

	// Brazilian IBAN: case-insensitive, continuous or space-grouped (4-4-4-4-4-4-4-1 = 29 chars)
	ibanBRRegex = regexp.MustCompile(`(?i)\bBR\d{2}(?:\s?\d{4}){5}\s?\d{3}[A-Z]\s?[0-9A-Z]\b`)

	// Structured co-occurrence for Brazilian bank account (supports plain, JSON-quoted, snake_case, and camelCase keys)
	bankAgencyRegex = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9_])(?:(?:[A-Za-z0-9_]*_)?(?i:agencia|agência|bank_?agency)|[a-z0-9]+(?:Agencia|Agência|AGENCIA|BankAgency))(?:_?(?i:banc[aá]ria|num|numero|número|cod|codigo|código))?["']?\s*[:=#]?\s*["']?(\d{4}(?:-[0-9Xx])?)\b["']?`,
	)
	bankAccountRegex = regexp.MustCompile(
		`(?:^|[^A-Za-z0-9_])(?:(?:[A-Za-z0-9_]*_)?(?i:conta|bank_?account)|[a-z0-9]+(?:Conta|CONTA|BankAccount))(?:_?(?i:banc[aá]ria|corrente|poupan[cç]a|sal[aá]rio|pagamento|num|numero|número))?["']?\s*[:=#]?\s*["']?(\d{4,12}(?:-[0-9Xx])?)\b["']?`,
	)
)

// normalizeContextText splits snake_case ('_') and camelCase/acronym boundaries into spaces
// so context keywords match identifiers like "numero_cnh", "userCnh", "tituloEleitor", "agencia_bancaria".
func normalizeContextText(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	runes := []rune(s)
	for i, r := range runes {
		if r == '_' {
			b.WriteByte(' ')
			continue
		}
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || (unicode.IsUpper(prev) && nextLower) {
				b.WriteByte(' ')
			}
		}
		b.WriteRune(r)
	}
	return b.String()
}

// hasUnicodeWordBoundary ensures a match in s is not immediately adjacent to Unicode letters
// (preventing e.g. "lápis" from matching "pis" or "pixel" from matching "pix").
func hasUnicodeWordBoundary(s string, start, end int) bool {
	if start > 0 {
		r, _ := utf8.DecodeLastRuneInString(s[:start])
		if unicode.IsLetter(r) {
			return false
		}
	}
	if end < len(s) {
		r, _ := utf8.DecodeRuneInString(s[end:])
		if unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

// hasContextMatch reports whether ctxRe matches any snake_case/camelCase/plain keyword in line.
func hasContextMatch(line string, ctxRe *regexp.Regexp) bool {
	norm := normalizeContextText(line)
	for _, loc := range ctxRe.FindAllStringIndex(norm, -1) {
		if hasUnicodeWordBoundary(norm, loc[0], loc[1]) {
			return true
		}
	}
	return false
}

// hasPrecedingContext checks whether ctxRe appears within maxWindow bytes before pos
// with no intervening numeric value or separate key-value record boundary
// (e.g. `{"empresa":"Acme","sku":"12ABC34501DE35"}` or `"pis=PIS_NUM cpf=CPF_NUM"`).
func hasPrecedingContext(line string, pos int, ctxRe *regexp.Regexp, maxWindow int) bool {
	winStart := pos - maxWindow
	if winStart < 0 {
		winStart = 0
	}
	for winStart < pos && !utf8.RuneStart(line[winStart]) {
		winStart++
	}
	window := normalizeContextText(line[winStart:pos])
	locs := ctxRe.FindAllStringIndex(window, -1)
	lastEnd := -1
	for _, loc := range locs {
		if hasUnicodeWordBoundary(window, loc[0], loc[1]) {
			lastEnd = loc[1]
		}
	}
	if lastEnd < 0 {
		return false
	}
	// Check the gap between the closest valid context keyword and the candidate
	between := window[lastEnd:]
	hasRecordSep := false
	hasKVAssign := false
	for i := 0; i < len(between); i++ {
		c := between[i]
		if isDigit(c) {
			return false
		}
		if c == ',' || c == ';' {
			hasRecordSep = true
		} else if c == ':' || c == '=' {
			hasKVAssign = true
		}
	}
	if hasRecordSep && hasKVAssign {
		return false
	}
	return true
}

// IsValidCNS validates a 15-digit Brazilian Cartão Nacional de Saúde (SUS)
// using the official DATASUS modulo-11 algorithm.
func IsValidCNS(raw string) bool {
	digits := onlyDigits(raw)
	if len(digits) != 15 || allSameDigit(digits) {
		return false
	}

	first := digits[0]
	switch first {
	case '1', '2':
		// Definitive CNS derived from 11-digit PIS base:
		// Compute base weighted sum over digits[0..10] with weights 15..5.
		baseSum := 0
		for i := 0; i < 11; i++ {
			baseSum += int(digits[i]-'0') * (15 - i)
		}
		dv := 11 - (baseSum % 11)
		if dv == 11 {
			dv = 0
		}
		mid := digits[11:14]
		if dv == 10 {
			// Official DATASUS rule: only when dv == 10 is mid "001" permitted
			if mid != "001" {
				return false
			}
			dv = 11 - ((baseSum + 2) % 11)
		} else {
			if mid != "000" {
				return false
			}
		}
		return dv == int(digits[14]-'0')
	case '7', '8', '9':
		// Provisional CNS: sum(d[i]*(15-i)) % 11 == 0
		sum := 0
		for i := 0; i < 15; i++ {
			sum += int(digits[i]-'0') * (15 - i)
		}
		return sum%11 == 0
	default:
		return false
	}
}

// FindCNS returns valid Brazilian CNS (SUS) matches on a line.
func FindCNS(line string) []RawMatch {
	var matches []RawMatch
	seen := map[int]bool{}

	for _, loc := range cnsFormattedRegex.FindAllStringIndex(line, -1) {
		if hasNumericDocBoundary(line, loc[0], loc[1]) && IsValidCNS(line[loc[0]:loc[1]]) {
			seen[loc[0]] = true
			matches = append(matches, RawMatch{Start: loc[0], End: loc[1], Value: line[loc[0]:loc[1]]})
		}
	}

	if hasContextMatch(line, cnsContextRegex) {
		for _, loc := range cnsRawRegex.FindAllStringIndex(line, -1) {
			if !seen[loc[0]] && hasNumericDocBoundary(line, loc[0], loc[1]) && hasPrecedingContext(line, loc[0], cnsContextRegex, 40) && IsValidCNS(line[loc[0]:loc[1]]) {
				seen[loc[0]] = true
				matches = append(matches, RawMatch{Start: loc[0], End: loc[1], Value: line[loc[0]:loc[1]]})
			}
		}
	}
	return matches
}

// IsValidPIS validates an 11-digit Brazilian PIS/PASEP/NIS/NIT number.
func IsValidPIS(raw string) bool {
	digits := onlyDigits(raw)
	if len(digits) != 11 || allSameDigit(digits) {
		return false
	}
	weights := [10]int{3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i := 0; i < 10; i++ {
		sum += int(digits[i]-'0') * weights[i]
	}
	dv := 11 - (sum % 11)
	if dv >= 10 {
		dv = 0
	}
	return dv == int(digits[10]-'0')
}

// FindPIS returns valid PIS/PASEP/NIS matches (unique mask or with preceding local context).
func FindPIS(line string) []RawMatch {
	var matches []RawMatch
	seen := map[int]bool{}

	for _, loc := range pisFormattedRegex.FindAllStringIndex(line, -1) {
		if hasNumericDocBoundary(line, loc[0], loc[1]) && IsValidPIS(line[loc[0]:loc[1]]) {
			seen[loc[0]] = true
			matches = append(matches, RawMatch{Start: loc[0], End: loc[1], Value: line[loc[0]:loc[1]]})
		}
	}

	if hasContextMatch(line, pisContextRegex) {
		for _, loc := range pisRawRegex.FindAllStringIndex(line, -1) {
			if !seen[loc[0]] && hasNumericDocBoundary(line, loc[0], loc[1]) && hasPrecedingContext(line, loc[0], pisContextRegex, 24) && IsValidPIS(line[loc[0]:loc[1]]) {
				seen[loc[0]] = true
				matches = append(matches, RawMatch{Start: loc[0], End: loc[1], Value: line[loc[0]:loc[1]]})
			}
		}
	}
	return matches
}

// IsValidVoterID validates a 12-digit Brazilian Título de Eleitor using the official TSE algorithm,
// including valid UF codes (01..28) and the SP (01) / MG (02) zero-remainder exception.
func IsValidVoterID(raw string) bool {
	digits := onlyDigits(raw)
	if len(digits) != 12 || allSameDigit(digits) {
		return false
	}

	uf, err := strconv.Atoi(digits[8:10])
	if err != nil || uf < 1 || uf > 28 {
		return false
	}

	sum1 := 0
	for i := 0; i < 8; i++ {
		sum1 += int(digits[i]-'0') * (i + 2)
	}
	dv1 := sum1 % 11
	if dv1 == 10 {
		dv1 = 0
	} else if dv1 == 0 && (uf == 1 || uf == 2) {
		dv1 = 1
	}
	if dv1 != int(digits[10]-'0') {
		return false
	}

	sum2 := int(digits[8]-'0')*7 + int(digits[9]-'0')*8 + dv1*9
	dv2 := sum2 % 11
	if dv2 == 10 {
		dv2 = 0
	} else if dv2 == 0 && (uf == 1 || uf == 2) {
		dv2 = 1
	}
	return dv2 == int(digits[11]-'0')
}

// FindVoterIDs returns valid Brazilian Título de Eleitor matches on a line.
func FindVoterIDs(line string) []RawMatch {
	var matches []RawMatch
	seen := map[int]bool{}

	for _, loc := range voterFormattedRegex.FindAllStringIndex(line, -1) {
		if hasNumericDocBoundary(line, loc[0], loc[1]) && IsValidVoterID(line[loc[0]:loc[1]]) {
			// Reject 16-digit card/ID prefixes or suffixes like "4111 1111 0167 9999" or "4111 0408 0668 0159"
			if loc[0] >= 2 && (line[loc[0]-1] == ' ' || line[loc[0]-1] == '.') && isDigit(line[loc[0]-2]) {
				continue
			}
			if loc[1]+1 < len(line) && (line[loc[1]] == ' ' || line[loc[1]] == '.') && isDigit(line[loc[1]+1]) {
				continue
			}
			seen[loc[0]] = true
			matches = append(matches, RawMatch{Start: loc[0], End: loc[1], Value: line[loc[0]:loc[1]]})
		}
	}

	if hasContextMatch(line, voterContextRegex) {
		for _, loc := range voterRawRegex.FindAllStringIndex(line, -1) {
			if !seen[loc[0]] && hasNumericDocBoundary(line, loc[0], loc[1]) && hasPrecedingContext(line, loc[0], voterContextRegex, 32) && IsValidVoterID(line[loc[0]:loc[1]]) {
				seen[loc[0]] = true
				matches = append(matches, RawMatch{Start: loc[0], End: loc[1], Value: line[loc[0]:loc[1]]})
			}
		}
	}
	return matches
}

// IsValidBrazilianIBAN validates a 29-character Brazilian IBAN using ISO 13616 / ISO 7064 Mod-97-10.
func IsValidBrazilianIBAN(raw string) bool {
	s := strings.ToUpper(strings.ReplaceAll(raw, " ", ""))
	if len(s) != 29 || !strings.HasPrefix(s, "BR") {
		return false
	}
	// ISO 13616 forbids check digits 00, 01, and 99
	check, err := strconv.Atoi(s[2:4])
	if err != nil || check < 2 || check > 98 {
		return false
	}
	rearranged := s[4:] + s[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		if c >= '0' && c <= '9' {
			rem = (rem*10 + int(c-'0')) % 97
		} else if c >= 'A' && c <= 'Z' {
			val := int(c-'A') + 10
			rem = (rem*100 + val) % 97
		} else {
			return false
		}
	}
	return rem == 1
}

// FindBankAccounts detects valid Brazilian IBANs and structured agency+account pairs.
// For agency+account co-occurrence, it emits only the account number span (never spanning
// intervening unrelated PII like CPFs or emails between agencia and conta).
func FindBankAccounts(line string) []RawMatch {
	var matches []RawMatch

	for _, loc := range ibanBRRegex.FindAllStringIndex(line, -1) {
		candidate := line[loc[0]:loc[1]]
		if IsValidBrazilianIBAN(candidate) {
			matches = append(matches, RawMatch{
				Start: loc[0],
				End:   loc[1],
				Value: candidate,
				Note:  "IBAN Brasileiro",
			})
		}
	}

	agLocs := bankAgencyRegex.FindAllStringSubmatchIndex(line, -1)
	acLocs := bankAccountRegex.FindAllStringSubmatchIndex(line, -1)
	if len(agLocs) > 0 && len(acLocs) > 0 {
		for _, ac := range acLocs {
			if len(ac) < 4 || ac[2] < 0 || ac[3] < 0 {
				continue
			}
			// Require a nearby agency within 160 bytes so unrelated records on huge lines don't pair
			nearby := false
			for _, ag := range agLocs {
				dist := ac[0] - ag[1]
				if dist < 0 {
					dist = ag[0] - ac[1]
				}
				if dist <= 160 {
					nearby = true
					break
				}
			}
			if nearby {
				matches = append(matches, RawMatch{
					Start: ac[2],
					End:   ac[3],
					Value: line[ac[2]:ac[3]],
					Note:  "Agência e Conta Bancária",
				})
			}
		}
	}

	return matches
}

// FindBankAccountFieldSpans returns the numeric value spans of both agency and account
// whenever they co-occur nearby on a line (used by mask.go to redact both values cleanly).
func FindBankAccountFieldSpans(line string) []RawMatch {
	agLocs := bankAgencyRegex.FindAllStringSubmatchIndex(line, -1)
	acLocs := bankAccountRegex.FindAllStringSubmatchIndex(line, -1)
	if len(agLocs) == 0 || len(acLocs) == 0 {
		return nil
	}

	var out []RawMatch
	usedAg := map[int]bool{}
	for _, ac := range acLocs {
		if len(ac) < 4 || ac[2] < 0 || ac[3] < 0 {
			continue
		}
		matchedAg := -1
		bestDist := 161
		for idx, ag := range agLocs {
			if len(ag) < 4 || ag[2] < 0 || ag[3] < 0 {
				continue
			}
			dist := ac[0] - ag[1]
			if dist < 0 {
				dist = ag[0] - ac[1]
			}
			if dist <= 160 && dist < bestDist {
				bestDist = dist
				matchedAg = idx
			}
		}
		if matchedAg >= 0 {
			if !usedAg[matchedAg] {
				usedAg[matchedAg] = true
				ag := agLocs[matchedAg]
				out = append(out, RawMatch{Start: ag[2], End: ag[3], Value: line[ag[2]:ag[3]], Note: "agencia"})
			}
			out = append(out, RawMatch{Start: ac[2], End: ac[3], Value: line[ac[2]:ac[3]], Note: "conta"})
		}
	}
	return out
}

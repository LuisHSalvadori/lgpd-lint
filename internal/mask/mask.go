package mask

import (
	"regexp"
	"sort"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
)

var (
	pemBeginRegex       = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)
	pemEndRegex         = regexp.MustCompile(`-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)
	pemInlineRegex      = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)
	pemBodyBase64Regex  = regexp.MustCompile(`^[A-Za-z0-9+/=]+$`)
	pemArmorHeaderRegex = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9\-]*:\s.*$`)
)

// Stats tracks how many items of each category were masked.
type Stats struct {
	CPFs    int
	CNPJs   int
	CNHs    int
	CNS     int
	PIS     int
	Voters  int
	Banks   int
	Cards   int
	Emails  int
	Phones  int
	Pix     int
	Secrets int
}

// Total returns the total number of masked PII/secret occurrences.
func (s Stats) Total() int {
	return s.CPFs + s.CNPJs + s.CNHs + s.CNS + s.PIS + s.Voters + s.Banks + s.Cards + s.Emails + s.Phones + s.Pix + s.Secrets
}

type replacement struct {
	start int
	end   int
	value string
}

// Text masks Brazilian PII, API tokens, and PEM/PGP private keys in arbitrary text (CSV, JSON, SQL, logs).
func Text(input string) (string, Stats) {
	lines := strings.Split(input, "\n")
	var total Stats

	addStats := func(st Stats) {
		total.CPFs += st.CPFs
		total.CNPJs += st.CNPJs
		total.CNHs += st.CNHs
		total.CNS += st.CNS
		total.PIS += st.PIS
		total.Voters += st.Voters
		total.Banks += st.Banks
		total.Cards += st.Cards
		total.Emails += st.Emails
		total.Phones += st.Phones
		total.Pix += st.Pix
		total.Secrets += st.Secrets
	}

	splitCR := func(line string) (string, string) {
		if strings.HasSuffix(line, "\r") {
			return strings.TrimSuffix(line, "\r"), "\r"
		}
		return line, ""
	}

	for i := 0; i < len(lines); i++ {
		clean, cr := splitCR(lines[i])

		// 1. Replace any single-line inline PEM/PGP spans first without destroying JSON/YAML/env wrappers.
		if inlineLocs := pemInlineRegex.FindAllStringIndex(clean, -1); len(inlineLocs) > 0 {
			var b strings.Builder
			pos := 0
			for _, loc := range inlineLocs {
				b.WriteString(clean[pos:loc[0]])
				b.WriteString("[REDACTED_PRIVATE_KEY]")
				pos = loc[1]
				total.Secrets++
			}
			b.WriteString(clean[pos:])
			clean = b.String()
		}

		// 2. Check for an unclosed multi-line PEM/PGP BEGIN header on this line.
		if beginLoc := pemBeginRegex.FindStringIndex(clean); beginLoc != nil {
			endLineIdx := -1
			var endLoc []int
			for j := i + 1; j < len(lines); j++ {
				nextClean, _ := splitCR(lines[j])
				if loc := pemEndRegex.FindStringIndex(nextClean); loc != nil {
					endLineIdx = j
					endLoc = loc
					break
				}
				if !isPEMBodyLine(strings.TrimSpace(nextClean)) {
					// Clearly non-PEM content encountered before END: abort so we never wipe the file.
					break
				}
			}

			if endLineIdx != -1 {
				// Matched full multi-line PEM/PGP block from lines[i] through lines[endLineIdx].
				total.Secrets++
				prefix := clean[:beginLoc[0]]
				maskedPrefix, st := maskLine(prefix)
				addStats(st)
				lines[i] = maskedPrefix + "[REDACTED_PRIVATE_KEY]" + cr

				for k := i + 1; k < endLineIdx; k++ {
					_, kcr := splitCR(lines[k])
					lines[k] = kcr
				}

				endClean, endCR := splitCR(lines[endLineIdx])
				suffix := endClean[endLoc[1]:]
				if suffix != "" {
					maskedSuffix, st := maskLine(suffix)
					addStats(st)
					lines[endLineIdx] = maskedSuffix + endCR
				} else {
					lines[endLineIdx] = endCR
				}
				i = endLineIdx
				continue
			}

			// No matching END (EOF or non-PEM content hit): only mask the BEGIN header itself,
			// leaving subsequent lines intact for normal line-by-line masking.
			clean = clean[:beginLoc[0]] + "[REDACTED_PRIVATE_KEY]" + clean[beginLoc[1]:]
			total.Secrets++
		}

		masked, st := maskLine(clean)
		lines[i] = masked + cr
		addStats(st)
	}
	return strings.Join(lines, "\n"), total
}

// isPEMBodyLine reports whether a trimmed line is plausible inside a PEM/PGP private key block
// (blank line after PGP armor headers, armor header like "Version: ..." / "Proc-Type: ...",
// or Base64 / PGP CRC24 checksum data).
func isPEMBodyLine(trimmed string) bool {
	if trimmed == "" {
		return true
	}
	if pemBodyBase64Regex.MatchString(trimmed) {
		return true
	}
	if pemArmorHeaderRegex.MatchString(trimmed) {
		return true
	}
	return false
}

func maskLine(line string) (string, Stats) {
	var reps []replacement
	var st Stats

	overlaps := func(s, e int) bool {
		for _, r := range reps {
			if s < r.end && e > r.start {
				return true
			}
		}
		return false
	}

	for _, m := range detector.FindPaymentGatewayTokens(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, "[REDACTED_TOKEN]"})
		st.Secrets++
	}

	for _, m := range detector.FindMessagingTokens(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, "[REDACTED_TOKEN]"})
		st.Secrets++
	}

	for _, m := range detector.FindPix(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, "[REDACTED_PIX]"})
		st.Pix++
	}

	for _, m := range detector.FindCNS(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, maskCNS(m.Value)})
		st.CNS++
	}

	for _, m := range detector.FindCreditCards(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, maskCard(m.Value)})
		st.Cards++
	}

	for _, m := range detector.FindCNPJs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, maskCNPJ(m.Value)})
		st.CNPJs++
	}

	for _, m := range detector.FindCNHs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, "***********"})
		st.CNHs++
	}

	for _, m := range detector.FindPIS(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, maskPIS(m.Value)})
		st.PIS++
	}

	for _, m := range detector.FindVoterIDs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, maskVoterID(m.Value)})
		st.Voters++
	}

	for _, m := range detector.FindBankAccounts(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		if m.Note == "IBAN Brasileiro" {
			reps = append(reps, replacement{m.Start, m.End, "[REDACTED_IBAN]"})
			st.Banks++
		}
	}

	for _, m := range detector.FindBankAccountFieldSpans(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, "****"})
		if m.Note == "conta" {
			st.Banks++
		}
	}

	for _, m := range detector.FindCPFs(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, maskCPF(m.Value)})
		st.CPFs++
	}

	for _, m := range detector.FindAllEmails(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, maskEmail(m.Value)})
		st.Emails++
	}

	for _, m := range detector.FindBRPhones(line) {
		if overlaps(m.Start, m.End) {
			continue
		}
		reps = append(reps, replacement{m.Start, m.End, maskPhone(m.Value)})
		st.Phones++
	}

	if len(reps) == 0 {
		return line, st
	}

	sort.Slice(reps, func(i, j int) bool {
		return reps[i].start < reps[j].start
	})

	var b strings.Builder
	b.Grow(len(line))
	pos := 0
	for _, r := range reps {
		if r.start < pos {
			continue
		}
		b.WriteString(line[pos:r.start])
		b.WriteString(r.value)
		pos = r.end
	}
	b.WriteString(line[pos:])
	return b.String(), st
}

func maskCPF(v string) string {
	if strings.Contains(v, ".") || strings.Contains(v, "-") {
		return "***.***.***-**"
	}
	return "***********"
}

func maskCNPJ(v string) string {
	if strings.Contains(v, ".") || strings.Contains(v, "/") {
		return "**.***.***/****-**"
	}
	return "**************"
}

func maskCNS(v string) string {
	if strings.Contains(v, " ") {
		return "*** **** **** ****"
	}
	return "***************"
}

func maskPIS(v string) string {
	if strings.Contains(v, ".") || strings.Contains(v, "-") {
		return "***.*****.**-*"
	}
	return "***********"
}

func maskVoterID(v string) string {
	if strings.Contains(v, " ") {
		return "**** **** ****"
	}
	if strings.Contains(v, ".") {
		return "****.****.****"
	}
	return "************"
}

func maskCard(v string) string {
	digitsLeft := 0
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' {
			digitsLeft++
		}
	}
	out := []byte(v)
	seen := 0
	for i := 0; i < len(out); i++ {
		if out[i] >= '0' && out[i] <= '9' {
			if seen < digitsLeft-4 {
				out[i] = '*'
			}
			seen++
		}
	}
	return string(out)
}

func maskEmail(v string) string {
	parts := strings.SplitN(v, "@", 2)
	if len(parts) != 2 || len(parts[0]) == 0 {
		return "***@***"
	}
	runes := []rune(parts[0])
	return string(runes[:1]) + "***@" + parts[1]
}

func maskPhone(v string) string {
	idx := strings.LastIndex(v, "-")
	if idx == -1 {
		// E.164 format without hyphen (e.g. +55119XXXXXXXX): mask all digits except last 4
		digitsTotal := 0
		for i := 0; i < len(v); i++ {
			if v[i] >= '0' && v[i] <= '9' {
				digitsTotal++
			}
		}
		if digitsTotal <= 4 {
			return "****-****"
		}
		out := []byte(v)
		seen := 0
		for i := 0; i < len(out); i++ {
			if out[i] >= '0' && out[i] <= '9' {
				if seen < digitsTotal-4 {
					out[i] = '*'
				}
				seen++
			}
		}
		return string(out)
	}
	prefix := []byte(v[:idx])
	for i := 0; i < len(prefix); i++ {
		if prefix[i] >= '0' && prefix[i] <= '9' {
			prefix[i] = '*'
		}
	}
	return string(prefix) + v[idx:]
}

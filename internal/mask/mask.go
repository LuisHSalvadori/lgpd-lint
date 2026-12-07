package mask

import (
	"sort"
	"strings"

	"github.com/LuisHSalvadori/lgpd-lint/internal/detector"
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

// Text masks Brazilian PII, API tokens, and PEM private keys in arbitrary text (CSV, JSON, SQL, logs).
func Text(input string) (string, Stats) {
	lines := strings.Split(input, "\n")
	var total Stats
	inPEM := false
	for i, line := range lines {
		cr := ""
		clean := line
		if strings.HasSuffix(clean, "\r") {
			cr = "\r"
			clean = strings.TrimSuffix(clean, "\r")
		}
		trimmed := strings.TrimSpace(clean)
		if inPEM {
			if strings.Contains(trimmed, "-----END ") && strings.Contains(trimmed, "PRIVATE KEY-----") {
				inPEM = false
				lines[i] = cr
			} else {
				lines[i] = cr
			}
			continue
		}
		if strings.Contains(trimmed, "-----BEGIN ") && strings.Contains(trimmed, "PRIVATE KEY-----") {
			total.Secrets++
			if !(strings.Contains(trimmed, "-----END ") && strings.Contains(trimmed, "PRIVATE KEY-----")) {
				inPEM = true
			}
			lines[i] = "[REDACTED_PRIVATE_KEY]" + cr
			continue
		}

		masked, st := maskLine(line)
		lines[i] = masked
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
	return strings.Join(lines, "\n"), total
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
		return "****-****"
	}
	prefix := []byte(v[:idx])
	for i := 0; i < len(prefix); i++ {
		if prefix[i] >= '0' && prefix[i] <= '9' {
			prefix[i] = '*'
		}
	}
	return string(prefix) + v[idx:]
}

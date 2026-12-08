package detector

import (
	"regexp"
	"strings"
)

var (
	emailRegex = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	// Brazilian phone numbers: optional +55, balanced DDD (XX) or XX with space, 8 or 9 digits with hyphen.
	brPhoneRegex = regexp.MustCompile(`(?:\+?55\s?)?(?:\(\d{2}\)\s?|\d{2}\s)9?\d{4}-\d{4}`)
)

// File extensions that appear after @2x/@3x in Retina asset names (e.g. logo@2x.png)
// and must never be treated as email TLDs by scan or mask.
var nonEmailAssetExts = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "svg": true, "ico": true,
	"avif": true, "bmp": true, "tiff": true, "css": true, "js": true, "mjs": true, "cjs": true,
	"ts": true, "tsx": true, "jsx": true, "json": true, "map": true, "woff": true, "woff2": true,
	"ttf": true, "otf": true, "eot": true, "pdf": true, "zip": true, "mp4": true, "mp3": true,
}

// Common placeholder/example domains that should not be flagged as personal emails.
var ignoredEmailDomains = map[string]bool{
	"example.com":              true,
	"example.org":              true,
	"example.net":              true,
	"example.com.br":           true,
	"exemplo.com.br":           true,
	"test.com":                 true,
	"users.noreply.github.com": true,
}

// Institutional / functional role mailboxes that do NOT identify a natural person
// (LGPD Art. 5º, I) or are legally required public channels such as DPO (LGPD Art. 41, § 1º).
var ignoredEmailRoleLocals = map[string]bool{
	// DPO / Privacy / Legal / Security (Art. 41 § 1º)
	"dpo":         true,
	"encarregado": true,
	"privacidade": true,
	"privacy":     true,
	"lgpd":        true,
	"gdpr":        true,
	"juridico":    true,
	"legal":       true,
	"compliance":  true,
	"security":    true,
	"seguranca":   true,
	"infosec":     true,
	"abuse":       true,
	"cert":        true,

	// Institutional contact & support
	"contato":      true,
	"contact":      true,
	"atendimento":  true,
	"suporte":      true,
	"support":      true,
	"help":         true,
	"helpdesk":     true,
	"sac":          true,
	"ouvidoria":    true,
	"faleconosco":  true,
	"fale-conosco": true,
	"info":         true,
	"hello":        true,
	"ola":          true,
	"oi":           true,

	// Commercial, financial, HR, admin & system mailboxes
	"comercial":     true,
	"vendas":        true,
	"sales":         true,
	"marketing":     true,
	"imprensa":      true,
	"press":         true,
	"midia":         true,
	"financeiro":    true,
	"billing":       true,
	"cobranca":      true,
	"fiscal":        true,
	"rh":            true,
	"hr":            true,
	"jobs":          true,
	"vagas":         true,
	"carreiras":     true,
	"careers":       true,
	"admin":         true,
	"administrator": true,
	"webmaster":     true,
	"postmaster":    true,
	"hostmaster":    true,
	"root":          true,
	"dev":           true,
	"devs":          true,
	"ops":           true,
	"devops":        true,
	"team":          true,
	"equipe":        true,
	"newsletter":    true,
	"notificacoes":  true,
	"notifications": true,
	"alerts":        true,
	"alertas":       true,
	"sistema":       true,
	"system":        true,
	"bot":           true,
	"ci":            true,
	"git":           true,
	"noreply":       true,
	"no-reply":      true,
	"donotreply":    true,
	"do-not-reply":  true,
	"nao-responder": true,
	"naoresponder":  true,
}

// Consumer freemail domains where role-like local parts (e.g. "oi" or "dev" on freemail)
// typically belong to natural persons rather than corporate institutional mailboxes.
var consumerEmailDomains = map[string]bool{
	"gmail.com":      true,
	"googlemail.com": true,
	"hotmail.com":    true,
	"outlook.com":    true,
	"live.com":       true,
	"yahoo.com":      true,
	"yahoo.com.br":   true,
	"icloud.com":     true,
	"me.com":         true,
	"uol.com.br":     true,
	"bol.com.br":     true,
	"terra.com.br":   true,
	"ig.com.br":      true,
	"globo.com":      true,
	"proton.me":      true,
	"protonmail.com": true,
}

// FindEmails returns personal email matches for static scanning (`LGPD004`),
// skipping placeholder domains, noreply addresses, and corporate functional/DPO role mailboxes.
func FindEmails(line string) []RawMatch {
	var matches []RawMatch
	locs := emailRegex.FindAllStringIndex(line, -1)
	for _, loc := range locs {
		candidate := line[loc[0]:loc[1]]
		if isIgnoredEmail(candidate) {
			continue
		}
		matches = append(matches, RawMatch{
			Start: loc[0],
			End:   loc[1],
			Value: candidate,
		})
	}
	return matches
}

// FindAllEmails returns all valid email matches for data redaction (`lgpd-lint mask`),
// skipping only obvious placeholder domains so real customer/B2B emails in dumps are always masked.
func FindAllEmails(line string) []RawMatch {
	var matches []RawMatch
	locs := emailRegex.FindAllStringIndex(line, -1)
	for _, loc := range locs {
		candidate := line[loc[0]:loc[1]]
		if isPlaceholderEmailDomain(candidate) {
			continue
		}
		matches = append(matches, RawMatch{
			Start: loc[0],
			End:   loc[1],
			Value: candidate,
		})
	}
	return matches
}

func isPlaceholderEmailDomain(email string) bool {
	parts := strings.Split(strings.ToLower(email), "@")
	if len(parts) != 2 {
		return true
	}
	domain := parts[1]
	// Reject Retina/asset filenames like logo@2x.png, icon@3x.svg
	if dot := strings.LastIndexByte(domain, '.'); dot > 0 && nonEmailAssetExts[domain[dot+1:]] {
		return true
	}
	if ignoredEmailDomains[domain] {
		return true
	}
	for ignored := range ignoredEmailDomains {
		if strings.HasSuffix(domain, "."+ignored) {
			return true
		}
	}
	return false
}

func isIgnoredEmail(email string) bool {
	if isPlaceholderEmailDomain(email) {
		return true
	}
	parts := strings.Split(strings.ToLower(email), "@")
	local, domain := parts[0], parts[1]

	if strings.HasPrefix(local, "noreply") || strings.HasPrefix(local, "no-reply") ||
		strings.HasPrefix(local, "no_reply") || strings.HasPrefix(local, "donotreply") ||
		strings.HasPrefix(local, "do-not-reply") || strings.HasPrefix(local, "do_not_reply") ||
		strings.HasPrefix(local, "nao-responder") || strings.HasPrefix(local, "nao_responder") ||
		strings.HasPrefix(local, "naoresponder") {
		return true
	}
	// Do not suppress role-like local parts on consumer freemail domains or when +subaddress
	// is present (e.g. freemail handles or "dpo+name" tags may identify a natural person).
	if consumerEmailDomains[domain] {
		return false
	}
	if ignoredEmailRoleLocals[local] {
		return true
	}
	return false
}

// FindBRPhones returns Brazilian phone number matches on a line.
func FindBRPhones(line string) []RawMatch {
	var matches []RawMatch
	locs := brPhoneRegex.FindAllStringIndex(line, -1)
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		// Require non-alphanumeric boundaries so hex/UUID substrings like "f1198765-4321-4abc" never match
		if !hasPhoneBoundary(line, start, end) {
			continue
		}
		candidate := line[start:end]
		digits := onlyDigits(candidate)
		if len(digits) >= 12 && strings.HasPrefix(digits, "55") {
			digits = digits[2:]
		}
		if len(digits) == 10 || len(digits) == 11 {
			if digits[0] != '0' && digits[1] != '0' && !isPlaceholderPhone(line, start, digits) {
				matches = append(matches, RawMatch{
					Start: start,
					End:   end,
					Value: candidate,
				})
			}
		}
	}
	return matches
}

// isPlaceholderPhone filters dummy example numbers such as "(48) 99999-8888" or "(11) 3333-3333"
// (subscriber part with <= 2 distinct digits) and values inside HTML/JSX placeholder attributes.
func isPlaceholderPhone(line string, start int, digits string) bool {
	subscriber := digits[2:]
	seen := make(map[byte]bool, 4)
	for i := 0; i < len(subscriber); i++ {
		seen[subscriber[i]] = true
	}
	if len(seen) <= 2 {
		return true
	}
	from := start - 40
	if from < 0 {
		from = 0
	}
	return strings.Contains(strings.ToLower(line[from:start]), "placeholder")
}

func isASCIIAlnum(b byte) bool {
	return isDigit(b) || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func hasPhoneBoundary(s string, start, end int) bool {
	if start > 0 && (isASCIIAlnum(s[start-1]) || s[start-1] == '-') {
		return false
	}
	if end < len(s) && (isASCIIAlnum(s[end]) || s[end] == '-') {
		return false
	}
	return true
}

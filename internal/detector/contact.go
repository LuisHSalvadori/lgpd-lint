package detector

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	// Valid RFC-like DNS labels (rejects empty/double-dot labels like foo@..bar or leading/trailing hyphens)
	emailRegex = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}`)
	// Brazilian phone numbers:
	// - E.164: +55 followed by valid DDD + 9-digit mobile or [2-5] 8-digit landline
	// - +55/55 with (DD) or DD space + 9-digit mobile (optional space after 9) or [2-5] 8-digit landline
	// - (DD) with 9-digit mobile (optional space after 9) or [2-5] 8-digit landline
	// - Unparenthesized DD space + 9-digit mobile (avoids date/port FPs like "May 15 2024-2026")
	brPhoneRegex = regexp.MustCompile(
		`(?:\+55\d{2}(?:9\d{8}|[2-5]\d{7})` +
			`|\+?55\s?(?:\(\d{2}\)\s?|\d{2}\s)(?:9\s?\d{4}|[2-5]\d{3})-\d{4}` +
			`|\(\d{2}\)\s?(?:9\s?\d{4}|[2-5]\d{3})-\d{4}` +
			`|\d{2}\s9\s?\d{4}-\d{4})`,
	)
)

// Official 67 Brazilian ANATEL DDD area codes.
var validANATELDDDs = map[string]bool{
	// SP
	"11": true, "12": true, "13": true, "14": true, "15": true, "16": true, "17": true, "18": true, "19": true,
	// RJ / ES
	"21": true, "22": true, "24": true, "27": true, "28": true,
	// MG
	"31": true, "32": true, "33": true, "34": true, "35": true, "37": true, "38": true,
	// PR / SC
	"41": true, "42": true, "43": true, "44": true, "45": true, "46": true, "47": true, "48": true, "49": true,
	// RS
	"51": true, "53": true, "54": true, "55": true,
	// DF / GO / TO / MT / MS / RO / AC
	"61": true, "62": true, "63": true, "64": true, "65": true, "66": true, "67": true, "68": true, "69": true,
	// BA / SE
	"71": true, "73": true, "74": true, "75": true, "77": true, "79": true,
	// PE / AL / PB / RN / CE / PI
	"81": true, "82": true, "83": true, "84": true, "85": true, "86": true, "87": true, "88": true, "89": true,
	// PA / AM / RR / AP / MA
	"91": true, "92": true, "93": true, "94": true, "95": true, "96": true, "97": true, "98": true, "99": true,
}

// File extensions that appear after @version/@2x/@env in filenames (e.g. logo@2x.png, backup@2026.sql)
// and must never be treated as email TLDs by scan or mask.
var nonEmailAssetExts = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "svg": true, "ico": true,
	"avif": true, "bmp": true, "tiff": true, "css": true, "scss": true, "sass": true, "less": true,
	"js": true, "mjs": true, "cjs": true, "ts": true, "tsx": true, "jsx": true, "json": true,
	"map": true, "woff": true, "woff2": true, "ttf": true, "otf": true, "eot": true, "pdf": true,
	"zip": true, "tar": true, "tgz": true, "rar": true, "mp4": true, "mp3": true, "wav": true,
	"ogg": true, "webm": true, "mov": true, "avi": true, "mkv": true, "wasm": true,
	"sql": true, "yaml": true, "yml": true, "toml": true, "env": true, "xml": true, "csv": true,
	"lock": true, "md": true, "txt": true, "log": true, "bak": true, "tmp": true, "ini": true,
	"cfg": true, "conf": true, "pem": true, "key": true, "crt": true, "pfx": true, "p12": true,
	"html": true, "htm": true, "vue": true, "svelte": true, "astro": true, "prisma": true,
	"graphql": true, "proto": true, "sum": true, "mod": true, "docx": true, "xlsx": true, "pptx": true,
	"exe": true, "dll": true,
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
// skipping only obvious placeholder domains and git SSH remotes (e.g. git@github.com:org/repo.git)
// so real customer/B2B emails in dumps are always masked.
func FindAllEmails(line string) []RawMatch {
	var matches []RawMatch
	locs := emailRegex.FindAllStringIndex(line, -1)
	for _, loc := range locs {
		candidate := line[loc[0]:loc[1]]
		if isPlaceholderEmailDomain(candidate) || strings.HasPrefix(strings.ToLower(candidate), "git@") {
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
			ddd := digits[:2]
			subscriber := digits[2:]
			validSubscriber := (len(subscriber) == 9 && subscriber[0] == '9') ||
				(len(subscriber) == 8 && subscriber[0] >= '2' && subscriber[0] <= '5')
			if validANATELDDDs[ddd] && validSubscriber && !isPlaceholderPhone(line, start, digits) {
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
	for from < start && !utf8.RuneStart(line[from]) {
		from++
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

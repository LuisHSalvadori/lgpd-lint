package detector

import (
	"regexp"
	"strings"
)

var (
	emailRegex = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	// Brazilian phone numbers: optional +55, DDD in parens or space, 8 or 9 digits with hyphen.
	brPhoneRegex = regexp.MustCompile(`(?:\+?55\s?)?\(?\d{2}\)?\s?9?\d{4}-\d{4}`)
)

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

// FindEmails returns personal email matches, skipping obvious example/noreply addresses.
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

func isIgnoredEmail(email string) bool {
	parts := strings.Split(strings.ToLower(email), "@")
	if len(parts) != 2 {
		return true
	}
	local, domain := parts[0], parts[1]
	if ignoredEmailDomains[domain] {
		return true
	}
	for ignored := range ignoredEmailDomains {
		if strings.HasSuffix(domain, "."+ignored) {
			return true
		}
	}
	if strings.HasPrefix(local, "noreply") || strings.HasPrefix(local, "no-reply") {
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
			if digits[0] != '0' && digits[1] != '0' {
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

package detector

import (
	"regexp"
	"strings"
)

var (
	emailRegex = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	// Brazilian phone numbers: optional +55, DDD in parens or space, 8 or 9 digits with hyphen/space.
	// Requires formatting cues (parens, +55, or hyphen) to avoid flagging arbitrary integers.
	brPhoneRegex = regexp.MustCompile(`(?:^|[^0-9])((?:\+?55\s?)?\(?\d{2}\)?\s?9?\d{4}-\d{4})(?:[^0-9]|$)`)
)

// Common placeholder/example domains that should not be flagged as personal emails.
var ignoredEmailDomains = map[string]bool{
	"example.com":     true,
	"example.org":     true,
	"example.net":     true,
	"example.com.br":  true,
	"exemplo.com.br":  true,
	"test.com":        true,
	"localhost":       true,
	"invalid":         true,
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
	if strings.HasPrefix(local, "noreply") || strings.HasPrefix(local, "no-reply") {
		return true
	}
	return false
}

// FindBRPhones returns Brazilian phone number matches on a line.
func FindBRPhones(line string) []RawMatch {
	var matches []RawMatch
	locs := brPhoneRegex.FindAllStringSubmatchIndex(line, -1)
	for _, loc := range locs {
		start, end := loc[2], loc[3]
		candidate := line[start:end]
		digits := onlyDigits(candidate)
		// Strip optional country code 55
		if len(digits) >= 12 && strings.HasPrefix(digits, "55") {
			digits = digits[2:]
		}
		if len(digits) == 10 || len(digits) == 11 {
			// Valid Brazilian DDDs are 11..99 (no 0 in either digit)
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

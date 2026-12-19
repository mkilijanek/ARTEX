package server

import (
	"regexp"
	"strings"

	"github.com/mkilijanek/artex/asm"
)

// asmAPIDescriptionPolicy is the ingestion policy of a declared response description (#324, owner decision of
// 2026-12-19): the normalizer has already bounded it (asm.OfflineOpenAPIMaxDescriptionBytes), checked it is valid UTF-8
// without control, format or markup characters and collapsed its whitespace. A description that looks like it carries a
// value (a URL, an e-mail address, a long hex, digit or token run, a UUID, a JWT, a credential assignment or a bearer
// credential) is withheld whole as asm.OfflineOpenAPIDescriptionRedacted, like a value-like name (asmAPIFieldPolicy):
// it is never partly edited, so a retained description is exactly the source text. Ordinary prose about credentials
// ("Invalid API key", "Token expired", "Unauthorized") is retained: only the value-carrying forms are refused.
func asmAPIDescriptionPolicy(s string) string {
	if strings.Contains(s, "://") {
		return asm.OfflineOpenAPIDescriptionRedacted
	}
	for _, re := range asmAPIDescriptionValueREs {
		if re.MatchString(s) {
			return asm.OfflineOpenAPIDescriptionRedacted
		}
	}
	for _, tok := range asmAPIDescriptionTokenRE.FindAllString(s, -1) {
		if strings.ContainsAny(tok, "0123456789") && strings.IndexFunc(tok, func(r rune) bool { return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' }) >= 0 {
			return asm.OfflineOpenAPIDescriptionRedacted
		}
	}
	return ""
}

var (
	asmAPIDescriptionValueREs = []*regexp.Regexp{
		regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+`), // e-mail address
		asmAPIHexRunRE,                                              // a hex run of 16 or more digits
		asmAPIUUIDLikeNamRE,                                         // a UUID
		regexp.MustCompile(`[0-9]{9,}`),                             // a long digit run (an account, card or phone number)
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}`),                // a JWT
		regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`), // a bearer credential
		// A credential assignment: a secret-like word followed by ":" or "=" and a value.
		regexp.MustCompile(`(?i)\b(pass(word|wd|phrase)?|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|authorization|session(id)?|cookie|credentials?|otp|pin)\s*[:=]\s*\S`),
	}
	// asmAPIDescriptionTokenRE finds long runs that read as one token; a run mixing letters and digits is a value.
	asmAPIDescriptionTokenRE = regexp.MustCompile(`[A-Za-z0-9+/_=-]{16,}`)
)

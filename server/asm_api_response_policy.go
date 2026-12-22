package server

import (
	"regexp"
	"strings"

	"github.com/mkilijanek/artex/asm"
)

// asmAPIDescriptionPolicy is the value filter of a declared response description (#324, owner decision of 2026-12-19). It
// is the ApproveDescription of the import and, through asm.APIDescriptionVerdict, is applied again when the description
// is exported, to records stored earlier too. It is a best-effort filter with known limits, not a guarantee that no
// secret is retained: a description that looks like it carries a value (a URL, an e-mail address, a long hex, digit or
// token run, a UUID, a JWT, a credential assignment or a bearer credential) is withheld whole as
// asm.OfflineOpenAPIDescriptionRedacted, like a value-like name (asmAPIFieldPolicy), and is never partly edited, so a
// retained description is exactly the source text. A value stated in plain prose ("Default password is hunter2") matches
// none of these forms and is retained; ordinary prose about credentials ("Invalid API key", "Token expired",
// "Unauthorized") is retained too.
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

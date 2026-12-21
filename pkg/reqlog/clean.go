package reqlog

import (
	"net/url"
	"strings"
	"unicode"
)

const (
	maxPath = 512
	// Redacted stands for a path segment that looks like a credential.
	Redacted = "[redacted]"
)

// secretWords: the segment after one of these is a credential more often
// than not (/reset-password/<token>, /invite/<code>).
var secretWords = []string{
	"token", "secret", "password", "passwd", "pwd", "apikey", "api-key", "api_key", "access-key", "access_key",
	"session", "auth", "credential", "invite", "invitation", "verify", "activate", "confirm", "unsubscribe", "webhook", "signature", "magic",
}

// CleanPath returns the path of a request target without its query, its
// fragment, its matrix parameters and, for an absolute URL, its scheme, user
// information and host. Segments that look like a credential become
// Redacted. A guess in doubt redacts: the time, host and check still answer
// whether a request was ours.
func CleanPath(target string) string {
	p := target
	if i := strings.Index(p, "://"); i >= 0 && !strings.ContainsAny(p[:i], "/?#") {
		p = p[i+3:]
		if j := strings.IndexAny(p, "/?#"); j >= 0 {
			p = p[j:]
		} else {
			p = "/"
		}
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	// An encoded separator is one to the server too.
	for _, enc := range []string{"%3f", "%3F", "%23"} {
		if i := strings.Index(p, enc); i >= 0 {
			p = p[:i]
		}
	}
	segs := strings.Split(p, "/")
	after := false
	for i, s := range segs {
		if j := strings.IndexByte(s, ';'); j >= 0 {
			s = s[:j]
		}
		dec := s
		for range 2 { // a double encoding hides nothing either
			if d, err := url.PathUnescape(dec); err == nil {
				dec = d
			}
		}
		switch {
		case s != "" && (after || secretLike(dec)):
			segs[i] = Redacted
			after = false
		default:
			segs[i] = s
			if s != "" {
				after = secretWord(dec)
			}
		}
	}
	return cleanWord(strings.Join(segs, "/"), maxPath)
}

func secretWord(s string) bool {
	if strings.Contains(s, ".") {
		return false // a file (/auth.js/x)
	}
	s = strings.ToLower(s)
	for _, w := range secretWords {
		if rest, ok := strings.CutPrefix(s, w); ok && (rest == "" || rest == "s" || rest[0] == '-' || rest[0] == '_') {
			return true
		}
		if rest, ok := strings.CutSuffix(s, w); ok && (strings.HasSuffix(rest, "-") || strings.HasSuffix(rest, "_")) {
			return true
		}
	}
	return false
}

// secretLike reports whether a decoded segment reads as a credential: a
// name=value or name:value pair of a secret name, user:password@, a signed
// token, or a long random run.
func secretLike(s string) bool {
	if strings.ContainsAny(s, "?#") || strings.Contains(s, "@") && strings.Contains(s, ":") {
		return true
	}
	if i := strings.IndexAny(s, "=:"); i > 0 && len(s) > i+1 {
		name := strings.ToLower(s[:i])
		for _, w := range secretWords {
			if strings.Contains(name, w) {
				return true
			}
		}
	}
	if len(s) >= 16 && strings.HasPrefix(s, "eyJ") {
		return true
	}
	longest, run, all := 0, 0, 0
	var up, low, dig bool
	random := func() bool { return dig && (up || low) || up && low }
	hit := false
	var rUp, rLow, rDig bool
	for _, c := range s {
		switch {
		case c >= 'A' && c <= 'Z':
			up, rUp = true, true
		case c >= 'a' && c <= 'z':
			low, rLow = true, true
		case c >= '0' && c <= '9':
			dig, rDig = true, true
		default:
			run, rUp, rLow, rDig = 0, false, false, false
			continue
		}
		run++
		all++
		longest = max(longest, run)
		if run >= 20 && rDig && (rUp || rLow) {
			hit = true
		}
	}
	// base64url may hold - and _: the whole segment counts then.
	return hit || all >= 32 && dig && up && low || longest >= 32 && random()
}

func cleanWord(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// Package labelvalue converts free-form identity attribute values into valid
// Kubernetes label values.
package labelvalue

import (
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// Normalize turns an arbitrary attribute value (for example "Research & Dev")
// into a valid Kubernetes label value ("research-dev").
//
// Rules: lowercase; any run of characters outside [a-z0-9._-] becomes a
// single "-"; leading/trailing non-alphanumerics are trimmed; the result is
// truncated to 63 characters (then re-trimmed). It returns ok=false when
// nothing usable remains, so callers can fall back to a default value.
func Normalize(raw string) (string, bool) {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
			lastDash = false
		default: // '-' and every other character collapse to one dash
			if !lastDash {
				b.WriteRune('-')
				lastDash = true
			}
		}
	}

	out := trim(b.String())
	if len(out) > validation.LabelValueMaxLength {
		out = trim(out[:validation.LabelValueMaxLength])
	}
	if out == "" || len(validation.IsValidLabelValue(out)) > 0 {
		return "", false
	}
	return out, true
}

func trim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
}

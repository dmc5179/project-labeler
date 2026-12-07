package controller

import (
	"regexp"
	"strings"
)

// UsernamePlaceholder is the Dev Spaces namespace template placeholder this
// controller can verify. Templates using <userid> cannot be checked against the
// username annotation.
const UsernamePlaceholder = "<username>"

var (
	nonNamespaceChars = regexp.MustCompile(`[^-a-z0-9]`)
	dashRuns          = regexp.MustCompile(`-+`)
)

// ExpectedNamespace renders a Dev Spaces namespace template (for example
// "<username>-devspaces", the CheCluster default) for an OpenShift username,
// the way Dev Spaces normalises namespace names: lowercase, characters outside
// [-a-z0-9] become "-", runs of "-" collapse, leading and trailing "-" are
// trimmed, at most 63 characters.
//
// ASSUMPTION (verify on a cluster): this matches che-server's normalisation.
// If it does not, affected namespaces get the default value with source
// "name-mismatch", which fails safe.
func ExpectedNamespace(template, username string) string {
	n := strings.ToLower(strings.ReplaceAll(template, UsernamePlaceholder, username))
	n = nonNamespaceChars.ReplaceAllString(n, "-")
	n = dashRuns.ReplaceAllString(n, "-")
	n = strings.Trim(n, "-")
	if len(n) > 63 {
		n = strings.TrimRight(n[:63], "-")
	}
	return n
}

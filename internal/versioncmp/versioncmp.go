// Package versioncmp compares versions by the rules of their package ecosystem.
package versioncmp

import (
	"strings"

	"github.com/git-pkgs/purl"
	"github.com/git-pkgs/vers"
)

// Scheme returns the vers scheme of an OSV ecosystem name or a PURL type.
func Scheme(ecosystem string) string {
	return purl.EcosystemToPURLType(ecosystem)
}

// Compare orders a package version against a bound from an advisory.
func Compare(version, bound, scheme string) int {
	version, bound = align(version, bound, scheme)
	return vers.CompareWithScheme(version, bound, scheme)
}

// align drops the parts that grype ignores when it matches a package version.
func align(version, bound, scheme string) (string, string) {
	switch scheme {
	case "rpm":
		// A package version without an epoch is compared without the bound's.
		if _, rest, found := strings.Cut(bound, ":"); found && !strings.Contains(version, ":") {
			bound = rest
		}
	case "bitnami":
		// A revision rebuilds the same upstream source.
		version, _, _ = strings.Cut(version, "-")
		bound, _, _ = strings.Cut(bound, "-")
	}
	return version, bound
}

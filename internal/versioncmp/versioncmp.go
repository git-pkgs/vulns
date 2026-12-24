// Package versioncmp compares versions by the rules of their package ecosystem.
package versioncmp

import (
	"strings"

	"github.com/git-pkgs/purl"
	"github.com/git-pkgs/vers"
)

const (
	apk     = "apk"
	bitnami = "bitnami"
	deb     = "deb"
	rpm     = "rpm"
	semver  = "semver"
)

// osvSchemes maps lowercased OSV ecosystem names to vers schemes, for the names
// that purl doesn't map to a PURL type.
var osvSchemes = map[string]string{
	"debian":          deb,
	"raspberry pi os": deb,
	"ubuntu":          deb,

	"alpaquita":                    apk,
	"bellsoft hardened containers": apk,
	"chainguard":                   apk,
	"cleanstart":                   apk,
	"minimos":                      apk,
	"wolfi":                        apk,

	"almalinux":   rpm,
	"azure linux": rpm,
	"mageia":      rpm,
	"openeuler":   rpm,
	"opensuse":    rpm,
	"photon os":   rpm,
	"red hat":     rpm,
	"rocky linux": rpm,
	"suse":        rpm,
}

// Scheme returns the vers scheme of an OSV ecosystem name, with or without
// a suffix such as the release in "Debian:12", or of a PURL type.
func Scheme(ecosystem string) string {
	name, _, _ := strings.Cut(strings.ToLower(ecosystem), ":")
	if s, ok := osvSchemes[name]; ok {
		return s
	}
	return purl.EcosystemToPURLType(name)
}

// Compare orders a package version against a bound from an advisory.
func Compare(version, bound, scheme string) int {
	version, bound = align(version, bound, scheme)
	return vers.CompareWithScheme(version, bound, scheme)
}

// Equal reports whether a package version is the one an advisory lists. Schemes
// can compare two versions they can't parse as equal, so those have to match
// exactly.
func Equal(version, listed, scheme string) bool {
	if version == listed {
		return true
	}
	version, listed = align(version, listed, scheme)
	return valid(version, scheme) && valid(listed, scheme) &&
		vers.CompareWithScheme(version, listed, scheme) == 0
}

// align drops the parts that grype ignores when it matches a package version.
func align(version, bound, scheme string) (string, string) {
	switch scheme {
	case rpm:
		// A package version without an epoch is compared without the bound's.
		if _, rest, found := strings.Cut(bound, ":"); found && !strings.Contains(version, ":") {
			bound = rest
		}
	case bitnami:
		// A revision rebuilds the same upstream source.
		version, _, _ = strings.Cut(version, "-")
		bound, _, _ = strings.Cut(bound, "-")
	}
	return version, bound
}

func valid(version, scheme string) bool {
	switch scheme {
	case "alpm", apk, "cargo", "composer", "conan", deb, "gem", "golang", "hex",
		"maven", "npm", "nuget", "pub", "pypi", rpm:
		return vers.ValidWithScheme(version, scheme)
	default:
		// vers has no rules for the scheme and would accept almost anything.
		return vers.ValidWithScheme(version, semver)
	}
}

package vulns

import "github.com/git-pkgs/purl"

// OSVPackage returns the ecosystem and name OSV files the package under, and
// reports whether OSV has an ecosystem for it. A package of a Linux
// distribution is named by its type and namespace, so pkg:deb/debian/curl is
// Debian and curl, not deb and debian/curl. When ok is false the ecosystem and
// name are still the best labels for the package, but OSV can't be queried
// with them.
func OSVPackage(p *purl.PURL) (ecosystem, name string, ok bool) {
	ecosystem, ok = purl.PURLToOSV(p.Type, p.Namespace)
	if !ok {
		ecosystem = purl.EcosystemToOSV(p.Type)
	}
	switch p.Type {
	case "deb", "rpm", "apk":
		return ecosystem, p.Name, ok
	}
	return ecosystem, p.FullName(), ok
}

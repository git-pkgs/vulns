package vl

import (
	"testing"

	"github.com/git-pkgs/purl"
)

func TestConvertVulnerabilityLabelsDistroPackageAsOSVDoes(t *testing.T) {
	p, err := purl.Parse("pkg:deb/debian/curl@7.88.1-10")
	if err != nil {
		t.Fatal(err)
	}
	v := convertVulnerability(apiVulnerability{}, p)
	if len(v.Affected) != 1 || v.Affected[0].Package.Ecosystem != "Debian" || v.Affected[0].Package.Name != "curl" {
		t.Errorf("Affected = %+v, want Debian / curl", v.Affected)
	}
}

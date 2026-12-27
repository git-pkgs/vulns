package vulncheck

import (
	"testing"

	"github.com/git-pkgs/purl"
)

func TestConvertVulnerabilitiesLabelsDistroPackageAsOSVDoes(t *testing.T) {
	p, err := purl.Parse("pkg:deb/debian/curl@7.88.1-10")
	if err != nil {
		t.Fatal(err)
	}
	got := convertVulnerabilities(purlData{
		CVEs:            []string{"CVE-2024-0001"},
		Vulnerabilities: []vulnCheckVuln{{Detection: "CVE-2024-0002", FixedVersion: "7.88.1-11"}},
	}, p)
	if len(got) != 2 {
		t.Fatalf("got %d vulnerabilities, want 2", len(got))
	}
	for _, v := range got {
		if len(v.Affected) != 1 || v.Affected[0].Package.Ecosystem != "Debian" || v.Affected[0].Package.Name != "curl" {
			t.Errorf("%s Affected = %+v, want Debian / curl", v.ID, v.Affected)
		}
	}
}

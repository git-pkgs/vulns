package vulns

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/git-pkgs/purl"
)

func TestVulnerabilitySeverityLevel(t *testing.T) {
	tests := []struct {
		name     string
		vuln     Vulnerability
		expected string
	}{
		{
			name: "critical from cvss v3 score",
			vuln: Vulnerability{
				Severity: []Severity{{Type: "CVSS_V3", Score: "9.8"}},
			},
			expected: LevelCritical,
		},
		{
			name: "high from cvss v3 vector",
			vuln: Vulnerability{
				Severity: []Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}},
			},
			expected: "high",
		},
		{
			name: "medium from database_specific",
			vuln: Vulnerability{
				DatabaseSpecific: map[string]any{"severity": "MODERATE"},
			},
			expected: "medium",
		},
		{
			name:     "unknown when no severity info",
			vuln:     Vulnerability{},
			expected: "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.vuln.SeverityLevel()
			if got != tt.expected {
				t.Errorf("SeverityLevel() = %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestVulnerabilityCVSSScore(t *testing.T) {
	tests := []struct {
		name     string
		vuln     Vulnerability
		expected float64
	}{
		{
			name: "parses bare score",
			vuln: Vulnerability{
				Severity: []Severity{{Type: "CVSS_V3", Score: "7.5"}},
			},
			expected: 7.5,
		},
		{
			name: "parses v3.1 vector",
			vuln: Vulnerability{
				Severity: []Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}},
			},
			expected: 7.5,
		},
		{
			name:     "returns -1 when no cvss",
			vuln:     Vulnerability{},
			expected: -1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.vuln.CVSSScore()
			if got != tt.expected {
				t.Errorf("CVSSScore() = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestVulnerabilityFixedVersion(t *testing.T) {
	vuln := Vulnerability{
		Affected: []Affected{
			{
				Package: Package{Ecosystem: "npm", Name: "lodash"},
				Ranges: []Range{
					{
						Type: "ECOSYSTEM",
						Events: []Event{
							{Introduced: "0"},
							{Fixed: "4.17.21"},
						},
					},
				},
			},
		},
	}

	got := vuln.FixedVersion("npm", "lodash")
	if got != "4.17.21" {
		t.Errorf("FixedVersion() = %q, want %q", got, "4.17.21")
	}

	got = vuln.FixedVersion("npm", "other")
	if got != "" {
		t.Errorf("FixedVersion() for different package = %q, want empty", got)
	}
}

func TestVulnerabilityIsVersionAffected(t *testing.T) {
	vuln := Vulnerability{
		Affected: []Affected{
			{
				Package: Package{Ecosystem: "npm", Name: "lodash"},
				Ranges: []Range{
					{
						Type: "SEMVER",
						Events: []Event{
							{Introduced: "4.0.0"},
							{Fixed: "4.17.21"},
						},
					},
				},
			},
		},
	}

	tests := []struct {
		version  string
		expected bool
	}{
		{"4.17.20", true},
		{"4.17.21", false},
		{"4.0.0", true},
		{"3.9.0", false},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			got := vuln.IsVersionAffected("npm", "lodash", tt.version)
			if got != tt.expected {
				t.Errorf("IsVersionAffected(%q) = %v, want %v", tt.version, got, tt.expected)
			}
		})
	}
}

func TestMatchesPackageOfDistribution(t *testing.T) {
	tests := []struct {
		packageEcosystem string
		ecosystem        string
		want             bool
	}{
		{"Debian:12", "Debian:12", true},
		{"Debian:12", "debian:12", true},
		{"Debian:12", "Debian", true},
		{"Debian", "Debian:12", true},
		{"Debian:12", "Debian:11", false},
		{"Debian:12", "Ubuntu", false},
		{"Debian:12", "Ubuntu:12", false},
		// A PURL type stands for every distribution that uses it.
		{"Debian:12", "deb", true},
		{"Ubuntu:24.04:LTS", "deb", true},
		{"Red Hat:enterprise_linux:9::baseos", "rpm", true},
		{"Alpine:v3.20", "apk", true},
		{"Debian:12", "rpm", false},
		{"deb", "Debian:12", false},
		{"crates.io", "cargo", true},
		{"Maven:https://repo.example.com/maven", "maven", true},
	}
	for _, tt := range tests {
		v := &Vulnerability{Affected: []Affected{{
			Package: Package{Ecosystem: tt.packageEcosystem, Name: "p"},
			Ranges:  []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "2"}}}},
		}}}
		if got := v.IsVersionAffected(tt.ecosystem, "p", "1"); got != tt.want {
			t.Errorf("%s: IsVersionAffected(%q) = %v, want %v", tt.packageEcosystem, tt.ecosystem, got, tt.want)
		}
	}
}

func TestIsVersionAffectedComparesByEcosystem(t *testing.T) {
	below := func(fixed string) Affected {
		return Affected{Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: fixed}}}}}
	}
	upTo := func(last string) Affected {
		return Affected{Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {LastAffected: last}}}}}
	}
	from := func(introduced, fixed string) Affected {
		return Affected{Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: introduced}, {Fixed: fixed}}}}}
	}
	listed := func(versions ...string) Affected { return Affected{Versions: versions} }

	tests := []struct {
		ecosystem string
		affected  Affected
		version   string
		want      bool
	}{
		{"rpm", below("1:2.0-1.el9"), "1:1.9-1.el9", true},
		{"rpm", below("1:2.0-1.el9"), "1:2.0-1.el9", false},
		{"rpm", below("1:3.0.7-25.el9"), "3.0.7-1.el9", true},
		{"Rocky Linux:9", below("1:2.0-1.el9"), "1:1.9-1.el9", true},
		{"apk", below("1.1.1b-r0"), "1.1.1a-r0", true},
		{"Alpine:v3.20", below("1.1.1b-r0"), "1.1.1b-r0", false},
		{"deb", below("1.0-1"), "1.0~rc1-1", true},
		{"Debian:12", upTo("1.0~rc1-1"), "1.0-1", false},
		{"Bitnami", from("1.0.0", "1.0.1"), "1.0.0-7", true},
		{"Bitnami", from("1.0.0", "1.0.1"), "1.0.1-1", false},
		{"Go", from("1.2.0", "1.3.0"), "v1.2.0", true},
		{"Go", from("1.2.0", "1.3.0"), "v1.3.0", false},
		{"rpm", listed("1:2.0-1.el9"), "2.0-1.el9", true},
		{"npm", listed("1.2.3"), "1.2.3+build", true},
		{"npm", listed("1.2.3"), "1.2.4", false},
		{"NuGet", listed("main"), "master", false},
	}
	for _, tt := range tests {
		tt.affected.Package = Package{Ecosystem: tt.ecosystem, Name: "p"}
		v := Vulnerability{Affected: []Affected{tt.affected}}
		if got := v.IsVersionAffected(tt.ecosystem, "p", tt.version); got != tt.want {
			t.Errorf("%s %+v: IsVersionAffected(%q) = %v, want %v", tt.ecosystem, tt.affected, tt.version, got, tt.want)
		}
	}
}

func TestVulnerabilityCVSS(t *testing.T) {
	vuln := Vulnerability{
		Severity: []Severity{
			{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
		},
	}

	cvss := vuln.CVSS()
	if cvss == nil {
		t.Fatal("CVSS() returned nil")
	}
	if cvss.Version != "3.1" {
		t.Errorf("CVSS().Version = %q, want %q", cvss.Version, "3.1")
	}
	if cvss.Score != 10.0 {
		t.Errorf("CVSS().Score = %v, want %v", cvss.Score, 10.0)
	}
	if cvss.Level != LevelCritical {
		t.Errorf("CVSS().Level = %q, want %q", cvss.Level, LevelCritical)
	}
}

func TestVulnerabilityJSONSerialization(t *testing.T) {
	vuln := Vulnerability{
		ID:        "CVE-2021-12345",
		Summary:   "Test vulnerability",
		Published: time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC),
		Severity:  []Severity{{Type: "CVSS_V3", Score: "7.5"}},
		Affected: []Affected{
			{
				Package: Package{Ecosystem: "npm", Name: "test-pkg"},
			},
		},
	}

	if vuln.ID != "CVE-2021-12345" {
		t.Errorf("unexpected ID: %s", vuln.ID)
	}
}

func TestVulnerabilityJSONOSVExportFields(t *testing.T) {
	vuln := Vulnerability{
		SchemaVersion: "1.7.5",
		ID:            "x_test-1",
		Summary:       "Test vulnerability",
		Related:       []string{"GHSA-abcd-1234-wxyz"},
		Affected: []Affected{
			{
				Ranges: []Range{
					{
						Type: "GIT",
						Repo: "https://github.com/example/repo",
						Events: []Event{
							{Introduced: "0"},
							{Fixed: "0123456789012345678901234567890123456789"},
						},
					},
				},
			},
		},
	}

	b, err := json.Marshal(vuln)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}

	if got["schema_version"] != "1.7.5" {
		t.Errorf("schema_version = %v, want 1.7.5", got["schema_version"])
	}
	related := got["related"].([]any)
	if len(related) != 1 || related[0] != "GHSA-abcd-1234-wxyz" {
		t.Errorf("related = %v, want GHSA-abcd-1234-wxyz", got["related"])
	}
	if _, ok := got["published"]; ok {
		t.Errorf("published must be omitted when zero: %s", b)
	}
	if _, ok := got["modified"]; ok {
		t.Errorf("modified must be omitted when zero: %s", b)
	}

	affected := got["affected"].([]any)[0].(map[string]any)
	if _, ok := affected["package"]; ok {
		t.Errorf("empty package must be omitted: %s", b)
	}
	r := affected["ranges"].([]any)[0].(map[string]any)
	if r["repo"] != "https://github.com/example/repo" {
		t.Errorf("range repo = %v, want repository URL", r["repo"])
	}
}

func TestOSVPackage(t *testing.T) {
	tests := []struct {
		purl      string
		ecosystem string
		name      string
		ok        bool
	}{
		{"pkg:deb/debian/curl@7.88.1-10", "Debian", "curl", true},
		{"pkg:deb/ubuntu/curl@7.88.1-10", "Ubuntu", "curl", true},
		{"pkg:rpm/redhat/curl@7.76.1", "Red Hat", "curl", true},
		{"pkg:apk/wolfi/curl@8.5.0-r0", "Wolfi", "curl", true},
		{"pkg:npm/%40scope/pkg@1.0.0", "npm", "@scope/pkg", true},
		{"pkg:pypi/requests@2.0.0", "PyPI", "requests", true},
		{"pkg:deb/gentoo/curl@8.5.0", "deb", "curl", false},
		{"pkg:generic/curl@8.5.0", "generic", "curl", false},
	}
	for _, tt := range tests {
		t.Run(tt.purl, func(t *testing.T) {
			p, err := purl.Parse(tt.purl)
			if err != nil {
				t.Fatal(err)
			}
			ecosystem, name, ok := OSVPackage(p)
			if ecosystem != tt.ecosystem || name != tt.name || ok != tt.ok {
				t.Errorf("OSVPackage = %q, %q, %v, want %q, %q, %v", ecosystem, name, ok, tt.ecosystem, tt.name, tt.ok)
			}
		})
	}
}

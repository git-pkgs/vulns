package grypedb

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/git-pkgs/purl"
	"github.com/git-pkgs/vulns"
)

// newFixtureDB writes a minimal v6 database: openssl for deb and rpm, each
// linked to different advisories under different releases.
func newFixtureDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnerability.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	for _, stmt := range []string{
		`CREATE TABLE db_metadata (model INTEGER)`,
		`INSERT INTO db_metadata VALUES (6)`,
		`CREATE TABLE blobs (id INTEGER PRIMARY KEY, value TEXT)`,
		`CREATE TABLE packages (id INTEGER PRIMARY KEY, ecosystem TEXT, name TEXT)`,
		`CREATE TABLE vulnerability_handles (id INTEGER PRIMARY KEY, name TEXT, blob_id INTEGER,
			published_date DATETIME, modified_date DATETIME)`,
		`CREATE TABLE operating_systems (id INTEGER PRIMARY KEY, name TEXT, release_id TEXT,
			major_version TEXT, minor_version TEXT, label_version TEXT, codename TEXT, channel TEXT)`,
		`CREATE TABLE affected_package_handles (id INTEGER PRIMARY KEY, vulnerability_id INTEGER,
			operating_system_id INTEGER, package_id INTEGER, blob_id INTEGER)`,
		`CREATE TABLE operating_system_specifier_overrides (alias TEXT, version TEXT, version_pattern TEXT,
			codename TEXT, channel TEXT, replacement TEXT, replacement_major_version TEXT,
			replacement_minor_version TEXT, replacement_label_version TEXT, replacement_channel TEXT,
			rolling NUMERIC, applicable_client_db_schemas TEXT)`,
		`INSERT INTO packages VALUES (1, 'deb', 'openssl'), (2, 'rpm', 'openssl'),
			(3, 'go-module', 'github.com/example/mod'),
			(4, 'rust-crate', 'example'),
			(5, 'java-archive', 'org.example:example'),
			(6, 'php-composer', 'example/example'),
			(7, 'gem', 'example'),
			(8, 'hex', 'example'),
			(9, 'dart-pub', 'example'),
			(10, 'npm', 'example'),
			(11, 'python', 'example'),
			(12, 'dotnet', 'example'),
			(13, 'swift', 'github.com/example/pkg'),
			(14, 'github-action', 'example/action'),
			(15, 'Bitnami', 'example'),
			(16, 'cpan', 'Example'),
			(17, 'alpm', 'example'),
			(18, 'npm', 'ranged'),
			(19, 'rpm', 'epochal')`,
		`INSERT INTO operating_systems VALUES
			(1, 'debian', 'debian', '12', '', '', 'bookworm', ''),
			(2, 'debian', 'debian', '11', '', '', 'bullseye', ''),
			(3, 'ubuntu', 'ubuntu', '22', '4', '', 'jammy', ''),
			(4, 'redhat', 'rhel', '9', '', '', '', ''),
			(5, 'redhat', 'rhel', '9', '0', '', '', 'eus'),
			(6, 'archlinux', 'arch', '', '', '', '', '')`,
		`INSERT INTO vulnerability_handles (id, name, blob_id) VALUES
			(1, 'DEBIAN-12-ONLY', 1), (2, 'DEBIAN-11-ONLY', 2), (3, 'UBUNTU-22.04-ONLY', 3),
			(4, 'RHEL-9', 4), (5, 'RHEL-9.0-EUS', 5),
			(6, 'GO-VULN', 6), (7, 'CARGO-VULN', 7), (8, 'MAVEN-VULN', 8), (9, 'COMPOSER-VULN', 9),
			(10, 'GEM-VULN', 10), (11, 'HEX-VULN', 11), (12, 'PUB-VULN', 12), (13, 'NPM-VULN', 13),
			(14, 'PYPI-VULN', 14), (15, 'NUGET-VULN', 15), (16, 'SWIFT-VULN', 16), (17, 'ACTION-VULN', 17),
			(18, 'BITNAMI-VULN', 18), (19, 'CPAN-VULN', 19), (20, 'ALPM-VULN', 20),
			(21, 'BELOW-2', 21), (22, 'TWO-RANGES', 22), (23, 'EXACT', 23), (24, 'NO-RANGES', 24),
			(25, 'NO-SYNTAX', 25), (26, 'NO-BLOB', 26), (27, 'EPOCH', 27),
			(28, 'NPM-VULN', 13)`,
		`INSERT INTO affected_package_handles (vulnerability_id, operating_system_id, package_id, blob_id) VALUES
			(1, 1, 1, 1), (2, 2, 1, 2), (3, 3, 1, 3), (4, 4, 2, 4), (5, 5, 2, 5),
			(6, NULL, 3, 6), (7, NULL, 4, 7), (8, NULL, 5, 8), (9, NULL, 6, 9), (10, NULL, 7, 10),
			(11, NULL, 8, 11), (12, NULL, 9, 12), (13, NULL, 10, 13), (14, NULL, 11, 14), (15, NULL, 12, 15),
			(16, NULL, 13, 16), (17, NULL, 14, 17), (18, NULL, 15, 18), (19, NULL, 16, 19), (20, 6, 17, 20),
			(21, NULL, 18, 101), (22, NULL, 18, 102), (23, NULL, 18, 103), (24, NULL, 18, 104),
			(25, NULL, 18, 105), (26, NULL, 18, NULL), (27, 4, 19, 106),
			(28, NULL, 10, 13)`,
		`INSERT INTO blobs VALUES
			(6, '{"ranges":[{"version":{"type":"go","constraint":">=1.0.0,<1.5.0"}}]}'),
			(18, '{"ranges":[{"version":{"type":"bitnami","constraint":">=1.0.0,<1.2.4-1"}}]}'),
			(101, '{"ranges":[{"version":{"type":"npm","constraint":"<2.0.0"},"fix":{"version":"2.0.0","state":"fixed"}}]}'),
			(102, '{"ranges":[{"version":{"type":"npm","constraint":">=1.0.0,<1.5.0 || >= 3.0.0, <= 3.1.0"}}]}'),
			(103, '{"ranges":[{"version":{"type":"npm","constraint":"= 1.2.3"}}]}'),
			(104, '{"cves":["CVE-2020-0001"]}'),
			(105, '{"ranges":[{"version":{"type":"npm","constraint":"somewhere before 2"}}]}'),
			(106, '{"ranges":[{"version":{"type":"rpm","constraint":">= 1:1.5-1.el9, < 1:2.0-1.el9"}}]}')`,
		`INSERT INTO operating_system_specifier_overrides (alias, version, version_pattern, codename, replacement,
			rolling, applicable_client_db_schemas) VALUES
			('rocky', '', '', '', 'rhel', 0, ''),
			('debian', '', '', '', 'ubuntu', 0, '< 6.0.3')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	return path
}

func TestQueryFiltersOSPackagesByDistro(t *testing.T) {
	s, err := New(newFixtureDB(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	tests := []struct {
		purl string
		want []string
	}{
		{"pkg:deb/debian/openssl@3.0.11-1?distro=debian-12", []string{"DEBIAN-12-ONLY"}},
		{"pkg:deb/debian/openssl@3.0.11-1?distro=bookworm", []string{"DEBIAN-12-ONLY"}},
		{"pkg:deb/debian/openssl@3.0.11-1", []string{"DEBIAN-11-ONLY", "DEBIAN-12-ONLY"}},
		{"pkg:deb/ubuntu/openssl@3.0.2?distro=ubuntu-22.04", []string{"UBUNTU-22.04-ONLY"}},
		{"pkg:deb/ubuntu/openssl@3.0.2?distro=ubuntu-v22.04", []string{"UBUNTU-22.04-ONLY"}},
		{"pkg:deb/openssl@3.0.11-1", []string{"DEBIAN-11-ONLY", "DEBIAN-12-ONLY", "UBUNTU-22.04-ONLY"}},
		{"pkg:deb/debian/openssl@3.0.11-1?distro=debian-99", nil},
		{"pkg:rpm/redhat/openssl@3.0.7-1?distro=rhel-9", []string{"RHEL-9"}},
		{"pkg:rpm/rocky/openssl@3.0.7-1?distro=rocky-9", []string{"RHEL-9"}},
		{"pkg:rpm/redhat/openssl@3.0.7-1?distro=rhel-9.0+eus", []string{"RHEL-9"}},
		{"pkg:rpm/redhat/openssl@3.0.7-1?distro=rhel", []string{"RHEL-9"}},
		{"pkg:rpm/rhel/openssl@3.0.7-1?distro=redhat", []string{"RHEL-9"}},
		{"pkg:deb/debian/openssl@3.0.11-1?distro=ubuntu", nil},
	}
	for _, tt := range tests {
		t.Run(tt.purl, func(t *testing.T) {
			p, err := purl.Parse(tt.purl)
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.Query(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, v := range got {
				ids = append(ids, v.ID)
				if name := v.Affected[0].Package.Name; name != "openssl" {
					t.Errorf("affected package name = %q, want openssl", name)
				}
			}
			slices.Sort(ids)
			if !slices.Equal(ids, tt.want) {
				t.Errorf("got %v, want %v", ids, tt.want)
			}
		})
	}
}

func TestQueryMatchesEcosystems(t *testing.T) {
	s, err := New(newFixtureDB(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	tests := []struct {
		purl string
		want string
	}{
		{"pkg:golang/github.com/example/mod@v1.0.0", "GO-VULN"},
		{"pkg:cargo/example@1.0.0", "CARGO-VULN"},
		{"pkg:maven/org.example/example@1.0.0", "MAVEN-VULN"},
		{"pkg:composer/example/example@1.0.0", "COMPOSER-VULN"},
		{"pkg:gem/example@1.0.0", "GEM-VULN"},
		{"pkg:hex/example@1.0.0", "HEX-VULN"},
		{"pkg:pub/example@1.0.0", "PUB-VULN"},
		{"pkg:npm/example@1.0.0", "NPM-VULN"},
		{"pkg:pypi/example@1.0.0", "PYPI-VULN"},
		{"pkg:nuget/example@1.0.0", "NUGET-VULN"},
		{"pkg:swift/github.com/example/pkg@1.0.0", "SWIFT-VULN"},
		{"pkg:githubactions/example/action@1.0.0", "ACTION-VULN"},
		{"pkg:bitnami/example@1.0.0", "BITNAMI-VULN"},
		{"pkg:cpan/AUTHOR/Example@1.0.0", "CPAN-VULN"},
		{"pkg:alpm/arch/example@1.0.0-1", "ALPM-VULN"},
	}
	for _, tt := range tests {
		t.Run(tt.purl, func(t *testing.T) {
			p, err := purl.Parse(tt.purl)
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.Query(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, v := range got {
				ids = append(ids, v.ID)
			}
			if !slices.Equal(ids, []string{tt.want}) {
				t.Errorf("got %v, want [%s]", ids, tt.want)
			}
		})
	}
}

func TestQueryFiltersByVersion(t *testing.T) {
	s, err := New(newFixtureDB(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// Rows with nothing to evaluate are always returned.
	const open = "NO-BLOB NO-RANGES NO-SYNTAX"
	tests := []struct {
		purl string
		want string
	}{
		{"pkg:npm/ranged", "BELOW-2 EXACT " + open + " TWO-RANGES"},
		{"pkg:npm/ranged@0.9.0", "BELOW-2 " + open},
		{"pkg:npm/ranged@1.2.3", "BELOW-2 EXACT " + open + " TWO-RANGES"},
		{"pkg:npm/ranged@1.2.3+build", "BELOW-2 EXACT " + open + " TWO-RANGES"},
		{"pkg:npm/ranged@1.5.0", "BELOW-2 " + open},
		{"pkg:npm/ranged@2.0.0", open},
		{"pkg:npm/ranged@3.1.0", open + " TWO-RANGES"},
		{"pkg:npm/ranged@3.1.1", open},
		{"pkg:golang/github.com/example/mod@v0.9.0", ""},
		{"pkg:golang/github.com/example/mod@v1.4.9", "GO-VULN"},
		{"pkg:golang/github.com/example/mod@v1.5.0", ""},
		{"pkg:bitnami/example@1.2.3-7", "BITNAMI-VULN"},
		{"pkg:bitnami/example@1.2.4-2", ""},
		{"pkg:rpm/redhat/epochal@1.4-1.el9?distro=rhel-9", ""},
		{"pkg:rpm/redhat/epochal@1.9-1.el9?distro=rhel-9", "EPOCH"},
		{"pkg:rpm/redhat/epochal@1:1.9-1.el9?distro=rhel-9", "EPOCH"},
		{"pkg:rpm/redhat/epochal@0:1.9-1.el9?distro=rhel-9", ""},
		{"pkg:rpm/redhat/epochal@2.0-1.el9?distro=rhel-9", ""},
	}
	for _, tt := range tests {
		t.Run(tt.purl, func(t *testing.T) {
			p, err := purl.Parse(tt.purl)
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.Query(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, v := range got {
				ids = append(ids, v.ID)
			}
			slices.Sort(ids)
			if joined := strings.Join(ids, " "); joined != tt.want {
				t.Errorf("got %q, want %q", joined, tt.want)
			}

			// IsVersionAffected agrees with the filter on every advisory of the package.
			version := p.Version
			if version == "" {
				return
			}
			p.Version = ""
			all, err := s.Query(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range all {
				pkg := v.Affected[0].Package
				want := slices.Contains(ids, v.ID)
				if got := v.IsVersionAffected(pkg.Ecosystem, pkg.Name, version); got != want {
					t.Errorf("%s IsVersionAffected(%q) = %v, want %v", v.ID, version, got, want)
				}
			}
		})
	}
}

func TestQueryReturnsVersionData(t *testing.T) {
	s, err := New(newFixtureDB(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	p, err := purl.Parse("pkg:npm/ranged")
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Query(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]vulns.Vulnerability{}
	for _, v := range got {
		byID[v.ID] = v
	}

	tests := []struct {
		id, version string
		affected    bool
	}{
		{"BELOW-2", "1.9.9", true},
		{"BELOW-2", "2.0.0", false},
		{"TWO-RANGES", "1.4.0", true},
		{"TWO-RANGES", "2.0.0", false},
		{"TWO-RANGES", "3.1.0", true},
		{"EXACT", "1.2.3", true},
		{"EXACT", "1.2.4", false},
		{"NO-RANGES", "9.9.9", true},
		{"NO-BLOB", "9.9.9", true},
	}
	for _, tt := range tests {
		v := byID[tt.id]
		if got := v.IsVersionAffected("npm", "ranged", tt.version); got != tt.affected {
			t.Errorf("%s IsVersionAffected(%s) = %v, want %v", tt.id, tt.version, got, tt.affected)
		}
	}
	below := byID["BELOW-2"]
	if fixed := below.FixedVersion("npm", "ranged"); fixed != "2.0.0" {
		t.Errorf("BELOW-2 FixedVersion = %q, want 2.0.0", fixed)
	}
}

func TestOSSpecifierFromPURL(t *testing.T) {
	tests := []struct {
		purl string
		want *osSpecifier
	}{
		{"pkg:deb/debian/openssl?distro=debian-12", &osSpecifier{name: "debian", major: "12"}},
		{"pkg:deb/ubuntu/openssl?distro=ubuntu-22.04", &osSpecifier{name: "ubuntu", major: "22", minor: "4"}},
		{"pkg:rpm/redhat/openssl?distro=rhel-9.2.1", &osSpecifier{name: "rhel", major: "9", minor: "2", rest: "1"}},
		{"pkg:deb/debian/openssl?distro=bookworm", &osSpecifier{name: "debian", label: "bookworm"}},
		{"pkg:apk/alpine/openssl?distro=alpine-edge", &osSpecifier{name: "alpine", label: "edge"}},
		{"pkg:apk/wolfi/openssl?distro=wolfi", &osSpecifier{name: "wolfi"}},
		{"pkg:deb/debian/openssl", &osSpecifier{name: "debian"}},
		{"pkg:deb/ubuntu/openssl?distro=ubuntu-22.04+esm", &osSpecifier{name: "ubuntu", major: "22", minor: "4"}},
		{"pkg:deb/ubuntu/openssl?distro=ubuntu-jammy+esm", &osSpecifier{name: "ubuntu", label: "jammy"}},
		{"pkg:rpm/opensuse/openssl?distro=opensuse-leap-15.5", &osSpecifier{name: "opensuse-leap", major: "15", minor: "5"}},
		{"pkg:rpm/redhat/openssl?distro=rhel:9", &osSpecifier{name: "rhel", major: "9"}},
		{"pkg:rpm/opensuse/openssl?distro=opensuse-leap", &osSpecifier{name: "opensuse-leap"}},
		{"pkg:deb/ubuntu/openssl?distro=ubuntu-v22.04", &osSpecifier{name: "ubuntu", major: "22", minor: "4"}},
		{"pkg:deb/openssl", nil},
	}
	for _, tt := range tests {
		p, err := purl.Parse(tt.purl)
		if err != nil {
			t.Fatal(err)
		}
		got := osSpecifierFromPURL(p)
		if (got == nil) != (tt.want == nil) || (got != nil && *got != *tt.want) {
			t.Errorf("%s: got %+v, want %+v", tt.purl, got, tt.want)
		}
	}
}

func TestQueryLabelsDistroPackagesAsOSVDoes(t *testing.T) {
	s, err := New(newFixtureDB(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	for purlString, ecosystem := range map[string]string{
		"pkg:deb/debian/openssl@3.0.11-1?distro=debian-12": "Debian",
		"pkg:deb/ubuntu/openssl@3.0.2?distro=ubuntu-22.04": "Ubuntu",
		"pkg:rpm/redhat/openssl@3.0.7-1?distro=rhel-9":     "Red Hat",
	} {
		p, err := purl.Parse(purlString)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Query(context.Background(), p)
		if err != nil || len(got) == 0 {
			t.Fatalf("Query(%s) = %v, %v, want a vulnerability", purlString, got, err)
		}
		for _, v := range got {
			if v.Affected[0].Package.Ecosystem != ecosystem || v.Affected[0].Package.Name != "openssl" {
				t.Errorf("%s: %s Affected = %+v, want %s / openssl", purlString, v.ID, v.Affected[0].Package, ecosystem)
			}
		}
	}
}

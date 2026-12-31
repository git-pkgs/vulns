package versioncmp

import "testing"

func TestScheme(t *testing.T) {
	for ecosystem, want := range map[string]string{
		"npm":                                "npm",
		"PyPI":                               "pypi",
		"crates.io":                          "cargo",
		"RubyGems":                           "gem",
		"Go":                                 "golang",
		"Packagist":                          "composer",
		"Packagist:https://drupal.example/8": "composer",
		"ConanCenter":                        "conan",
		"Bitnami":                            "bitnami",
		"deb":                                "deb",
		"Debian:12":                          "deb",
		"Ubuntu:22.04:LTS":                   "deb",
		"alpine":                             "apk",
		"Alpine:v3.20":                       "apk",
		"Wolfi":                              "apk",
		"rpm":                                "rpm",
		"Red Hat:enterprise_linux:9::baseos": "rpm",
		"Rocky Linux:9":                      "rpm",
		"SwiftURL":                           "swift",
		"":                                   "",
	} {
		if got := Scheme(ecosystem); got != want {
			t.Errorf("Scheme(%q) = %q, want %q", ecosystem, got, want)
		}
	}
}

func TestCompare(t *testing.T) {
	tests := []struct {
		scheme, version, bound string
		want                   int
	}{
		{"rpm", "1:1.9-1.el9", "1:2.0-1.el9", -1},
		{"rpm", "3.0.7-1.el9", "1:3.0.7-25.el9", -1},
		{"rpm", "3.0.7-26.el9", "1:3.0.7-25.el9", 1},
		{"rpm", "0:3.0.7-26.el9", "1:3.0.7-25.el9", -1},
		{"rpm", "1:1.0-1.el9", "2.0-1.el9", 1},
		{"apk", "1.1.1a-r0", "1.1.1b-r0", -1},
		{"deb", "1.0~rc1-1", "1.0-1", -1},
		{"deb", "2.0-1", "1:1.0-1", -1},
		{"bitnami", "1.0.0-7", "1.0.0", 0},
		{"bitnami", "1.0.0", "1.0.0-7", 0},
		{"npm", "1.0.0-7", "1.0.0", -1},
		{"golang", "v1.4.9", "1.5.0", -1},
		{"golang", "v1.5.0", "1.5.0", 0},
		{"swift", "1.2.3", "1.10.0", -1},
	}
	for _, tt := range tests {
		if got := Compare(tt.version, tt.bound, tt.scheme); got != tt.want {
			t.Errorf("Compare(%q, %q, %q) = %d, want %d", tt.version, tt.bound, tt.scheme, got, tt.want)
		}
	}
}

func TestCompareEqual(t *testing.T) {
	tests := []struct {
		scheme, version, listed string
		want                    bool
	}{
		{"npm", "1.2.3+build", "1.2.3", true},
		{"npm", "1.2.4", "1.2.3", false},
		{"pypi", "1.0", "1.0.0", true},
		{"golang", "v1.2.3", "1.2.3", true},
		{"rpm", "3.0.7-25.el9", "1:3.0.7-25.el9", true},
		{"rpm", "0:3.0.7-25.el9", "1:3.0.7-25.el9", false},
		{"bitnami", "1.2.3-7", "1.2.3", true},
		{"swift", "1.2.3+build", "1.2.3", true},

		// None of these versions is valid for the scheme.
		{"nuget", "main", "master", false},
		{"apk", "main", "master", false},
		{"npm", "1.1.1a-r0", "1.1.1b-r0", false},
		{"swift", "1.1.1a-r0", "1.1.1b-r0", false},

		{"nuget", "main", "main", true},
		{"rpm", "", "", true},
	}
	for _, tt := range tests {
		if got := Compare(tt.version, tt.listed, tt.scheme) == 0; got != tt.want {
			t.Errorf("Compare(%q, %q, %q) == 0 is %v, want %v", tt.version, tt.listed, tt.scheme, got, tt.want)
		}
	}
}

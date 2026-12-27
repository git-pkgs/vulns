package osv

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/git-pkgs/purl"
)

func TestQuery(t *testing.T) {
	fixture := loadFixture(t, "query_response.json")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/query" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Method != "POST" {
			t.Errorf("unexpected method: %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture)
	}))
	defer server.Close()

	source := New(WithBaseURL(server.URL))
	p := purl.MakePURL("npm", "lodash", "4.17.20")

	vulns, err := source.Query(context.Background(), p)
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}

	if len(vulns) != 1 {
		t.Fatalf("expected 1 vulnerability, got %d", len(vulns))
	}

	v := vulns[0]
	if v.ID != "GHSA-jf85-cpcp-j695" {
		t.Errorf("unexpected ID: %s", v.ID)
	}
	if v.Summary != "Prototype Pollution in lodash" {
		t.Errorf("unexpected summary: %s", v.Summary)
	}
	if len(v.Aliases) != 1 || v.Aliases[0] != "CVE-2020-8203" {
		t.Errorf("unexpected aliases: %v", v.Aliases)
	}
	if len(v.Affected) != 1 {
		t.Errorf("expected 1 affected, got %d", len(v.Affected))
	}
	if v.Affected[0].Package.Name != "lodash" {
		t.Errorf("unexpected package name: %s", v.Affected[0].Package.Name)
	}
}

func TestQueryBatch(t *testing.T) {
	fixture := loadFixture(t, "batch_query_response.json")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/querybatch" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture)
	}))
	defer server.Close()

	source := New(WithBaseURL(server.URL))
	purls := []*purl.PURL{
		purl.MakePURL("npm", "lodash", "4.17.20"),
		purl.MakePURL("npm", "express", "4.17.1"),
	}

	results, err := source.QueryBatch(context.Background(), purls)
	if err != nil {
		t.Fatalf("QueryBatch failed: %v", err)
	}

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	// First package has 1 vulnerability
	if len(results[0]) != 1 {
		t.Errorf("expected 1 vulnerability for lodash, got %d", len(results[0]))
	}

	// Second package has no vulnerabilities
	if len(results[1]) != 0 {
		t.Errorf("expected 0 vulnerabilities for express, got %d", len(results[1]))
	}
}

func TestGet(t *testing.T) {
	fixture := loadFixture(t, "get_vulnerability_response.json")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/vulns/GHSA-jf85-cpcp-j695" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Method != "GET" {
			t.Errorf("unexpected method: %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture)
	}))
	defer server.Close()

	source := New(WithBaseURL(server.URL))

	v, err := source.Get(context.Background(), "GHSA-jf85-cpcp-j695")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}

	if v == nil {
		t.Fatal("expected vulnerability, got nil")
	}
	if v.ID != "GHSA-jf85-cpcp-j695" {
		t.Errorf("unexpected ID: %s", v.ID)
	}
}

func TestGetNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	source := New(WithBaseURL(server.URL))

	v, err := source.Get(context.Background(), "NONEXISTENT")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if v != nil {
		t.Errorf("expected nil, got %v", v)
	}
}

func TestQueryNoVulnerabilities(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns": []}`))
	}))
	defer server.Close()

	source := New(WithBaseURL(server.URL))
	p := purl.MakePURL("npm", "safe-package", "1.0.0")

	vulns, err := source.Query(context.Background(), p)
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}

	if len(vulns) != 0 {
		t.Errorf("expected 0 vulnerabilities, got %d", len(vulns))
	}
}

func TestName(t *testing.T) {
	source := New()
	if source.Name() != "osv" {
		t.Errorf("unexpected name: %s", source.Name())
	}
}

func TestDefaultUserAgent(t *testing.T) {
	var gotUA string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns": []}`))
	}))
	defer server.Close()

	source := New(WithBaseURL(server.URL))
	p := purl.MakePURL("npm", "test", "1.0.0")
	_, _ = source.Query(context.Background(), p)

	if gotUA != "vulns" {
		t.Errorf("default User-Agent = %q, want %q", gotUA, "vulns")
	}
}

func TestCustomUserAgent(t *testing.T) {
	var gotUA string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns": []}`))
	}))
	defer server.Close()

	source := New(WithBaseURL(server.URL), WithUserAgent("git-pkgs/1.0"))
	p := purl.MakePURL("npm", "test", "1.0.0")
	_, _ = source.Query(context.Background(), p)

	if gotUA != "git-pkgs/1.0" {
		t.Errorf("User-Agent = %q, want %q", gotUA, "git-pkgs/1.0")
	}
}

func TestUserAgentOnGet(t *testing.T) {
	var gotUA string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	source := New(WithBaseURL(server.URL), WithUserAgent("test-agent"))
	_, _ = source.Get(context.Background(), "GHSA-test")

	if gotUA != "test-agent" {
		t.Errorf("Get User-Agent = %q, want %q", gotUA, "test-agent")
	}
}

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join("testdata", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to load fixture %s: %v", name, err)
	}
	return data
}

func TestSwiftRegistryIdentityRejected(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, string(body))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/querybatch" {
			_, _ = w.Write([]byte(`{"results":[{}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	source := New(WithBaseURL(server.URL))

	registry, err := purl.Parse("pkg:swift/Mona/Linked-List@1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	coordinates, err := purl.Parse("pkg:swift/github.com/Apple/Swift-NIO@1.2.3")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := source.Query(context.Background(), registry); !errors.Is(err, ErrUnsupportedIdentity) {
		t.Errorf("Query err = %v, want ErrUnsupportedIdentity", err)
	}
	if _, err := source.QueryBatch(context.Background(), []*purl.PURL{coordinates, registry}); !errors.Is(err, ErrUnsupportedIdentity) {
		t.Errorf("QueryBatch err = %v, want ErrUnsupportedIdentity", err)
	}
	if len(requests) != 0 {
		t.Fatalf("unsupported identities reached OSV: %q", requests)
	}

	if _, err := source.Query(context.Background(), coordinates); err != nil {
		t.Errorf("Query source coordinates: %v", err)
	}
	if _, err := source.QueryBatch(context.Background(), []*purl.PURL{coordinates}); err != nil {
		t.Errorf("QueryBatch source coordinates: %v", err)
	}
	if len(requests) != 2 || !strings.Contains(requests[0], `"github.com/Apple/Swift-NIO"`) {
		t.Errorf("requests = %q", requests)
	}
}

func TestDistroPackagesUseOSVDistroEcosystem(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, string(body))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/querybatch" {
			_, _ = w.Write([]byte(`{"results":[{}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	source := New(WithBaseURL(server.URL))

	tests := []struct{ purl, ecosystem string }{
		{"pkg:deb/debian/curl@7.88.1-10", "Debian"},
		{"pkg:deb/ubuntu/curl@7.88.1-10", "Ubuntu"},
		{"pkg:rpm/redhat/curl@7.76.1", "Red Hat"},
		{"pkg:apk/wolfi/curl@8.5.0-r0", "Wolfi"},
	}
	for _, tt := range tests {
		t.Run(tt.purl, func(t *testing.T) {
			p, err := purl.Parse(tt.purl)
			if err != nil {
				t.Fatal(err)
			}
			requests = nil
			if _, err := source.Query(context.Background(), p); err != nil {
				t.Fatalf("Query: %v", err)
			}
			if _, err := source.QueryBatch(context.Background(), []*purl.PURL{p}); err != nil {
				t.Fatalf("QueryBatch: %v", err)
			}
			if len(requests) != 2 {
				t.Fatalf("requests = %q, want 2", requests)
			}
			want := `"ecosystem":"` + tt.ecosystem + `"`
			for _, body := range requests {
				if !strings.Contains(body, want) {
					t.Errorf("request %s does not contain %s", body, want)
				}
				// OSV files distribution packages under their bare name: Debian / curl, not debian/curl.
				if !strings.Contains(body, `"name":"curl"`) {
					t.Errorf("request %s does not name the package curl", body)
				}
			}
		})
	}
}

func TestPackagesWithoutOSVEcosystemAreNotQueried(t *testing.T) {
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, string(body))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/querybatch" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.Unmarshal(body, &req)
		results := make([]string, len(req.Queries))
		for i, q := range req.Queries {
			results[i] = `{"vulns":[{"id":"` + q.Package.Name + `"}]}`
		}
		_, _ = w.Write([]byte(`{"results":[` + strings.Join(results, ",") + `]}`))
	}))
	defer server.Close()
	source := New(WithBaseURL(server.URL))

	// OSV has no ecosystem for a gentoo, fedora or postmarketos package, or for the generic type.
	for _, s := range []string{"pkg:deb/gentoo/curl@8.5.0", "pkg:rpm/fedora/curl@8.5.0", "pkg:apk/postmarketos/curl@8.5.0", "pkg:generic/curl@8.5.0"} {
		p, err := purl.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		got, err := source.Query(context.Background(), p)
		if err != nil || len(got) != 0 {
			t.Errorf("Query(%s) = %v, %v, want an empty result", s, got, err)
		}
		got2, err := source.QueryBatch(context.Background(), []*purl.PURL{p})
		if err != nil || len(got2) != 1 || len(got2[0]) != 0 {
			t.Errorf("QueryBatch(%s) = %v, %v, want one empty slot", s, got2, err)
		}
	}
	if len(requests) != 0 {
		t.Fatalf("packages without an OSV ecosystem reached OSV: %q", requests)
	}

	var purls []*purl.PURL
	for _, s := range []string{"pkg:deb/debian/curl@7.88.1-10", "pkg:deb/gentoo/wget@1.0", "pkg:generic/skipped@1", "pkg:pypi/requests@2.0.0", "pkg:rpm/fedora/gone@1"} {
		p, err := purl.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		purls = append(purls, p)
	}
	got, err := source.QueryBatch(context.Background(), purls)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, vs := range got {
		id := ""
		if len(vs) > 0 {
			id = vs[0].ID
		}
		ids = append(ids, id)
	}
	if want := []string{"curl", "", "", "requests", ""}; !slices.Equal(ids, want) {
		t.Errorf("batch results = %q, want %q: one slot per input, in input order", ids, want)
	}
	if len(requests) != 1 || strings.Count(requests[0], `"ecosystem"`) != 2 {
		t.Errorf("requests = %q, want one batch with the two queryable packages", requests)
	}
}

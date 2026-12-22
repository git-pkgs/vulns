package grypedb

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/git-pkgs/purl"
	"github.com/klauspost/compress/zstd"
)

// The archive name has colons, like the timestamp in the real one.
const testArchivePath = "/databases/v6/vulnerability-db_v6.1.11_2026-12-21T00:21:05Z_1.tar.zst"

func tarZst(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func fixtureDBContent(t *testing.T) []byte {
	t.Helper()
	content, err := os.ReadFile(newFixtureDB(t))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// serveDB serves a latest.json and the archive it names. An empty checksum is
// replaced by the archive's real one.
func serveDB(t *testing.T, archive []byte, checksum string) string {
	t.Helper()
	if checksum == "" {
		h := sha256.Sum256(archive)
		checksum = "sha256:" + hex.EncodeToString(h[:])
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/databases/v6/latest.json":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":        "active",
				"schemaVersion": "v6.1.11",
				"path":          filepath.Base(testArchivePath),
				"checksum":      checksum,
			})
		case testArchivePath:
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return ts.URL + "/databases/v6/latest.json"
}

func TestDownloadVerifiesChecksum(t *testing.T) {
	latestURL := serveDB(t, tarZst(t, map[string][]byte{dbFileName: fixtureDBContent(t)}), "")

	path, err := downloadFrom(context.Background(), nil, latestURL, t.TempDir())
	if err != nil {
		t.Fatalf("download with good checksum failed: %v", err)
	}
	s, err := New(path)
	if err != nil {
		t.Fatalf("opening the downloaded database: %v", err)
	}
	defer func() { _ = s.Close() }()

	got, err := s.Query(context.Background(), purl.New("gem", "", "example", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "GEM-VULN" {
		t.Errorf("Query on the downloaded database = %v, want GEM-VULN", got)
	}
}

func TestDownloadIndexesDatabase(t *testing.T) {
	latestURL := serveDB(t, tarZst(t, map[string][]byte{dbFileName: fixtureDBContent(t)}), "")
	destDir := t.TempDir()

	path, err := downloadFrom(context.Background(), nil, latestURL, destDir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	// The same join and collation as in Query.
	rows, err := db.Query(`EXPLAIN QUERY PLAN SELECT aph.id FROM affected_package_handles aph
		JOIN packages pkg ON aph.package_id = pkg.id
		WHERE pkg.ecosystem = 'gem' COLLATE NOCASE AND pkg.name = 'example' COLLATE NOCASE`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"idx_pkg_eco_name (ecosystem=? AND name=?)", "idx_aph_package (package_id=?)"} {
		if !strings.Contains(plan.String(), want) {
			t.Errorf("query plan does not use %s:\n%s", want, plan.String())
		}
	}

	entries, err := os.ReadDir(destDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("destination holds %d files, want only the database", len(entries))
	}
}

func TestDownloadKeepsExistingDatabaseWhenIndexingFails(t *testing.T) {
	archive := tarZst(t, map[string][]byte{dbFileName: []byte("not a SQLite database, but long enough to be read as one")})
	latestURL := serveDB(t, archive, "")

	destDir := t.TempDir()
	existing := filepath.Join(destDir, dbFileName)
	if err := os.WriteFile(existing, []byte("previous database"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := downloadFrom(context.Background(), nil, latestURL, destDir)
	if err == nil || !strings.Contains(err.Error(), "indexing database") {
		t.Fatalf("expected an indexing error, got: %v", err)
	}
	content, err := os.ReadFile(existing)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "previous database" {
		t.Errorf("existing database was replaced with %q", content)
	}
}

func TestDownloadRejectsChecksumMismatch(t *testing.T) {
	archive := tarZst(t, map[string][]byte{dbFileName: []byte("database content")})
	latestURL := serveDB(t, archive, "sha256:0000000000000000000000000000000000000000000000000000000000000000")

	destDir := t.TempDir()
	existing := filepath.Join(destDir, dbFileName)
	if err := os.WriteFile(existing, []byte("previous database"), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := downloadFrom(context.Background(), nil, latestURL, destDir)
	if err == nil {
		t.Fatal("expected checksum mismatch error, got nil")
	}
	if !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got: %v", err)
	}

	content, err := os.ReadFile(existing)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "previous database" {
		t.Errorf("existing database was replaced with %q", content)
	}
	entries, err := os.ReadDir(destDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("destination holds %d files, want only the existing database", len(entries))
	}
}

func TestDownloadIgnoresOtherArchiveEntries(t *testing.T) {
	archive := tarZst(t, map[string][]byte{"../../escape.db": []byte("outside")})
	latestURL := serveDB(t, archive, "")

	destDir := filepath.Join(t.TempDir(), "nested", "dest")
	_, err := downloadFrom(context.Background(), nil, latestURL, destDir)
	if err == nil || !strings.Contains(err.Error(), "not found in archive") {
		t.Fatalf("expected a missing database error, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(destDir, "..", "..", "escape.db")); !os.IsNotExist(err) {
		t.Errorf("archive entry was written outside the destination: %v", err)
	}
}

func TestNewAutoDownloadUsesHTTPClient(t *testing.T) {
	var used, deadline bool
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		used = true
		_, deadline = r.Context().Deadline()
		return nil, http.ErrUseLastResponse
	})}

	_, err := New(filepath.Join(t.TempDir(), "db"), WithAutoDownload(), WithHTTPClient(client))
	if err == nil {
		t.Fatal("expected the download to fail")
	}
	if !used {
		t.Error("the client from WithHTTPClient was not used for the download")
	}
	if !deadline {
		t.Error("the download request has no deadline")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Package grypedb provides a vulnerability source backed by the Grype vulnerability database.
// The database is a SQLite file that can be downloaded from Anchore's CDN or used locally.
package grypedb

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/git-pkgs/purl"
	"github.com/git-pkgs/vulns"
	"github.com/git-pkgs/vulns/internal/versioncmp"
	"github.com/klauspost/compress/zstd"

	_ "modernc.org/sqlite"
)

const (
	// LatestDBURL is the URL of the document describing the latest database archive.
	LatestDBURL = "https://grype.anchore.io/databases/v6/latest.json"

	// DefaultTimeout bounds the request for LatestDBURL.
	DefaultTimeout = 60 * time.Second

	// The archive is a few hundred megabytes, so it gets a longer limit.
	archiveTimeout = 30 * time.Minute

	dbFileName = "vulnerability.db"

	// The v6 database is over 3 GB unpacked.
	maxDBSize = 16 << 30
)

// Source implements vulns.Source using a local Grype database.
type Source struct {
	db           *sql.DB
	dbDir        string
	httpClient   *http.Client
	autoDownload bool
}

// Option configures a Source.
type Option func(*Source)

// WithHTTPClient sets a custom HTTP client for downloading the database.
func WithHTTPClient(c *http.Client) Option {
	return func(s *Source) {
		s.httpClient = c
	}
}

// WithAutoDownload enables automatic downloading of the database if missing.
func WithAutoDownload() Option {
	return func(s *Source) {
		s.autoDownload = true
	}
}

// New creates a new Grype database source.
// If dbPath points to a directory, it looks for vulnerability.db inside it.
// If dbPath points to a file, it uses that file directly.
// With WithAutoDownload(), downloads the database if missing.
func New(dbPath string, opts ...Option) (*Source, error) {
	s := &Source{}
	for _, opt := range opts {
		opt(s)
	}

	// Determine if path is a directory or file
	info, err := os.Stat(dbPath)
	switch {
	case err == nil && info.IsDir():
		s.dbDir = dbPath
		dbPath = filepath.Join(dbPath, "vulnerability.db")
	case err == nil:
		s.dbDir = filepath.Dir(dbPath)
	case os.IsNotExist(err):
		// Path doesn't exist - treat as directory for auto-download
		s.dbDir = dbPath
		dbPath = filepath.Join(dbPath, "vulnerability.db")
	default:
		return nil, fmt.Errorf("checking path: %w", err)
	}

	// Check if database exists
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		if !s.autoDownload {
			return nil, fmt.Errorf("database not found at %s (use WithAutoDownload to fetch automatically)", dbPath)
		}
		// Download the database
		downloadedPath, err := downloadFrom(context.Background(), s.httpClient, LatestDBURL, s.dbDir)
		if err != nil {
			return nil, fmt.Errorf("downloading database: %w", err)
		}
		dbPath = downloadedPath
	}

	db, err := sql.Open("sqlite", dbPath+"?mode=ro")
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	// Verify it's a valid grype v6 database
	var model int
	err = db.QueryRow("SELECT model FROM db_metadata").Scan(&model)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("reading db metadata: %w", err)
	}
	const expectedModel = 6
	if model != expectedModel {
		_ = db.Close()
		return nil, fmt.Errorf("unsupported database model version: %d (expected 6)", model)
	}

	s.db = db
	return s, nil
}

// Download downloads the latest Grype database to the specified directory and
// adds the indexes that Query uses. Returns the path to the database file.
func Download(ctx context.Context, destDir string) (string, error) {
	return downloadFrom(ctx, nil, LatestDBURL, destDir)
}

func downloadFrom(ctx context.Context, client *http.Client, latestURL, destDir string) (string, error) {
	if client == nil {
		client = &http.Client{}
	}
	// A deadline on the context also covers a caller's client that has no timeout.
	ctx, cancel := context.WithTimeout(ctx, archiveTimeout)
	defer cancel()

	latest, err := fetchLatest(ctx, client, latestURL)
	if err != nil {
		return "", err
	}
	if latest.Path == "" || latest.Checksum == "" {
		return "", fmt.Errorf("latest database document has no path or checksum")
	}

	// The path is relative to the document, and has colons in its timestamp.
	base, err := url.Parse(latestURL)
	if err != nil {
		return "", fmt.Errorf("parsing latest database URL: %w", err)
	}
	archiveURL := base.ResolveReference(&url.URL{Path: latest.Path})

	req, err := http.NewRequestWithContext(ctx, "GET", archiveURL.String(), nil)
	if err != nil {
		return "", fmt.Errorf("creating download request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("downloading database: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download failed with status %d", resp.StatusCode)
	}

	const dirPerm = 0755
	if err := os.MkdirAll(destDir, dirPerm); err != nil {
		return "", fmt.Errorf("creating destination directory: %w", err)
	}

	// Unpack beside the destination so a failed download leaves any existing database alone.
	tmp, err := os.CreateTemp(destDir, dbFileName+".*")
	if err != nil {
		return "", fmt.Errorf("creating output file: %w", err)
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()

	hasher := sha256.New()
	body := io.TeeReader(resp.Body, hasher)

	if err := extractDB(body, tmp); err != nil {
		return "", err
	}
	// The checksum covers the whole archive, not only the bytes the tar reader consumed.
	if _, err := io.Copy(io.Discard, io.LimitReader(body, maxDBSize)); err != nil {
		return "", fmt.Errorf("downloading database: %w", err)
	}

	got := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
	if got != latest.Checksum {
		return "", fmt.Errorf("checksum mismatch: got %s, want %s", got, latest.Checksum)
	}

	const filePerm = 0644
	if err := tmp.Chmod(filePerm); err != nil {
		return "", fmt.Errorf("writing database: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("writing database: %w", err)
	}
	if err := addIndexes(ctx, tmp.Name()); err != nil {
		return "", fmt.Errorf("indexing database: %w", err)
	}
	dbPath := filepath.Join(destDir, dbFileName)
	if err := os.Rename(tmp.Name(), dbPath); err != nil {
		return "", fmt.Errorf("writing database: %w", err)
	}

	return dbPath, nil
}

// addIndexes creates the indexes Query needs. The published database has none on
// these tables, so without them every query scans both.
func addIndexes(ctx context.Context, dbPath string) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return err
	}
	for _, stmt := range []string{
		"CREATE INDEX IF NOT EXISTS idx_pkg_eco_name ON packages(ecosystem COLLATE NOCASE, name COLLATE NOCASE)",
		"CREATE INDEX IF NOT EXISTS idx_aph_package ON affected_package_handles(package_id)",
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			_ = db.Close()
			return err
		}
	}
	return db.Close()
}

func fetchLatest(ctx context.Context, client *http.Client, latestURL string) (*latestDB, error) {
	ctx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", latestURL, nil)
	if err != nil {
		return nil, fmt.Errorf("creating latest database request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching latest database document: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("latest database request failed with status %d", resp.StatusCode)
	}

	const maxDocumentSize = 1 << 20
	var latest latestDB
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDocumentSize)).Decode(&latest); err != nil {
		return nil, fmt.Errorf("decoding latest database document: %w", err)
	}
	return &latest, nil
}

// extractDB writes the database file from a .tar.zst archive to w. Entry names
// are only compared, never used as paths.
func extractDB(archive io.Reader, w io.Writer) error {
	zr, err := zstd.NewReader(archive)
	if err != nil {
		return fmt.Errorf("creating zstd reader: %w", err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("%s not found in archive", dbFileName)
		}
		if err != nil {
			return fmt.Errorf("reading archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg || path.Base(hdr.Name) != dbFileName {
			continue
		}
		if hdr.Size > maxDBSize {
			return fmt.Errorf("%s is %d bytes, over the %d byte limit", dbFileName, hdr.Size, int64(maxDBSize))
		}
		if _, err := io.Copy(w, tr); err != nil {
			return fmt.Errorf("writing database: %w", err)
		}
		return nil
	}
}

// Name returns "grype".
func (s *Source) Name() string {
	return "grype"
}

// Close closes the database connection.
func (s *Source) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// Query returns vulnerabilities affecting the package identified by the PURL.
func (s *Source) Query(ctx context.Context, p *purl.PURL) ([]vulns.Vulnerability, error) {
	ecosystem := purlTypeToGrypeEcosystem(p.Type)
	if ecosystem == "" {
		return nil, nil
	}

	query := `
		SELECT
			vh.name,
			vh.blob_id,
			vh.published_date,
			vh.modified_date,
			aph.blob_id,
			ab.value
		FROM affected_package_handles aph
		JOIN packages pkg ON aph.package_id = pkg.id
		JOIN vulnerability_handles vh ON aph.vulnerability_id = vh.id
		LEFT JOIN blobs ab ON ab.id = aph.blob_id
		WHERE pkg.ecosystem = ? COLLATE NOCASE
		AND pkg.name = ? COLLATE NOCASE
	`
	pkgName := p.FullName()
	// OS packages are stored under their bare name; the namespace is the distribution.
	// A cpan namespace is the author, which the DB doesn't record.
	if osPackageTypes[p.Type] || p.Type == "cpan" {
		pkgName = p.Name
	}
	args := []any{ecosystem, pkgName}
	osvEcosystem, _, _ := vulns.OSVPackage(p)

	if osPackageTypes[p.Type] {
		if spec := osSpecifierFromPURL(p); spec != nil {
			ids, err := s.operatingSystemIDs(ctx, spec)
			if err != nil {
				return nil, err
			}
			if len(ids) == 0 {
				return nil, nil
			}
			query += " AND aph.operating_system_id IN (?" + strings.Repeat(", ?", len(ids)-1) + ")"
			for _, id := range ids {
				args = append(args, id)
			}
		}
	}

	query += " ORDER BY vh.name, vh.blob_id, aph.id"

	matches, err := s.matchHandles(ctx, query, args, p)
	if err != nil {
		return nil, err
	}

	var results []vulns.Vulnerability
	for _, m := range matches {
		v := vulns.Vulnerability{
			ID: m.name,
		}
		if m.published.Valid {
			v.Published = m.published.Time
		}
		if m.modified.Valid {
			v.Modified = m.modified.Time
		}

		s.addDetails(ctx, &v, m.blobID)

		// Add affected package info
		affected := vulns.Affected{
			Package: vulns.Package{
				Ecosystem: osvEcosystem,
				Name:      pkgName,
				PURL:      p.String(),
			},
		}
		for _, pkg := range m.packages {
			pkg.addTo(&affected)
		}
		v.Affected = append(v.Affected, affected)

		results = append(results, v)
	}

	return results, nil
}

// handleMatch is one advisory with the affected-package rows linking it to the
// queried package.
type handleMatch struct {
	name                string
	blobID              int64
	published, modified sql.NullTime
	packages            []affectedPackage
	affected            bool
}

// matchHandles runs query, which must be ordered by advisory name and blob, and returns the
// advisories with at least one row affecting the PURL's version.
func (s *Source) matchHandles(ctx context.Context, query string, args []any, p *purl.PURL) ([]*handleMatch, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying database: %w", err)
	}
	defer func() { _ = rows.Close() }()

	scheme := versioncmp.Scheme(p.Type)
	var all []*handleMatch
	var cur *handleMatch
	seen := map[int64]bool{}
	for rows.Next() {
		var m handleMatch
		var pkgBlobID sql.NullInt64
		var pkgBlob sql.NullString
		if err := rows.Scan(&m.name, &m.blobID, &m.published, &m.modified, &pkgBlobID, &pkgBlob); err != nil {
			return nil, fmt.Errorf("scanning row: %w", err)
		}
		// Providers can each have a handle for the same advisory and blob.
		if cur == nil || m.name != cur.name || m.blobID != cur.blobID {
			cur = &m
			all = append(all, cur)
			clear(seen)
		}
		// The same blob is linked once per operating system release.
		if pkgBlobID.Valid && seen[pkgBlobID.Int64] {
			continue
		}
		seen[pkgBlobID.Int64] = true

		pkg := parseAffectedPackage(pkgBlob.String)
		cur.packages = append(cur.packages, pkg)
		if pkg.affects(p.Version, scheme) {
			cur.affected = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	matched := all[:0]
	for _, m := range all {
		if m.affected {
			matched = append(matched, m)
		}
	}
	return matched, nil
}

// QueryBatch queries multiple packages.
func (s *Source) QueryBatch(ctx context.Context, purls []*purl.PURL) ([][]vulns.Vulnerability, error) {
	results := make([][]vulns.Vulnerability, len(purls))
	for i, p := range purls {
		v, err := s.Query(ctx, p)
		if err != nil {
			return nil, fmt.Errorf("querying %s: %w", p.String(), err)
		}
		results[i] = v
	}
	return results, nil
}

// Get fetches a specific vulnerability by ID.
func (s *Source) Get(ctx context.Context, id string) (*vulns.Vulnerability, error) {
	query := `
		SELECT vh.name, vh.blob_id, vh.published_date, vh.modified_date
		FROM vulnerability_handles vh
		WHERE vh.name = ? COLLATE NOCASE
	`

	var name string
	var blobID int64
	var publishedDate, modifiedDate sql.NullTime

	err := s.db.QueryRowContext(ctx, query, id).Scan(&name, &blobID, &publishedDate, &modifiedDate)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("querying database: %w", err)
	}

	v := &vulns.Vulnerability{
		ID: name,
	}
	if publishedDate.Valid {
		v.Published = publishedDate.Time
	}
	if modifiedDate.Valid {
		v.Modified = modifiedDate.Time
	}

	s.addDetails(ctx, v, blobID)

	return v, nil
}

// addDetails fills in the advisory's blob fields, leaving them empty when the
// blob can't be read.
func (s *Source) addDetails(ctx context.Context, v *vulns.Vulnerability, blobID int64) {
	blob, err := s.getBlob(ctx, blobID)
	if err != nil || blob == nil {
		return
	}
	if blob.Summary != "" {
		v.Summary = blob.Summary
	}
	if blob.Detail != "" {
		v.Details = blob.Detail
	}
	v.Aliases = blob.Aliases
	for _, ref := range blob.References {
		v.References = append(v.References, vulns.Reference{
			Type: "WEB",
			URL:  ref.URL,
		})
	}
	for _, sev := range blob.Severities {
		v.Severity = append(v.Severity, vulns.Severity{
			Type:  sev.Scheme,
			Score: sev.Value,
		})
	}
}

func (s *Source) getBlob(ctx context.Context, id int64) (*vulnerabilityBlob, error) {
	var value string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM blobs WHERE id = ?", id).Scan(&value)
	if err != nil {
		return nil, err
	}

	var blob vulnerabilityBlob
	if err := json.Unmarshal([]byte(value), &blob); err != nil {
		return nil, err
	}
	return &blob, nil
}

func purlTypeToGrypeEcosystem(purlType string) string {
	switch purlType {
	case "npm":
		return "npm"
	case "pypi":
		return "python"
	case "gem":
		return "gem"
	case "cargo":
		return "rust-crate"
	case "golang":
		return "go-module"
	case "maven":
		return "java-archive"
	case "nuget":
		return "dotnet"
	case "composer":
		return "php-composer"
	case "hex":
		return "hex"
	case "pub":
		return "dart-pub"
	case "swift":
		return "swift"
	case "githubactions":
		return "github-action"
	case "bitnami":
		return "bitnami"
	case "cpan":
		return "cpan"
	case "alpm":
		return "alpm"
	case "apk":
		return "apk"
	case "deb":
		return "deb"
	case "rpm":
		return "rpm"
	default:
		return ""
	}
}

// Database types

type latestDB struct {
	Path     string `json:"path"`
	Checksum string `json:"checksum"`
}

type vulnerabilityBlob struct {
	ID         string      `json:"id"`
	Summary    string      `json:"summary"`
	Detail     string      `json:"detail"`
	Aliases    []string    `json:"aliases"`
	References []reference `json:"references"`
	Severities []severity  `json:"severities"`
}

type reference struct {
	URL string `json:"url"`
}

type severity struct {
	Scheme string `json:"scheme"`
	Value  string `json:"value"`
	Source string `json:"source"`
}

package archive

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/tdx"
)

// Index lists what is on file for one domain, so a reader that can fetch files by
// path but cannot list directories finds every record (GATEWAY-EVIDENCE.md §5.3).
// It is derived from the records and rewritten whenever they change. Nothing in
// it is evidence: a reader that trusts a value here has trusted whoever wrote the
// branch, so verifiers take only paths from it and check the files themselves.
type Index struct {
	Version  int           `json:"version"`
	Platform string        `json:"platform"`
	Domain   string        `json:"domain"`
	Records  []IndexRecord `json:"records"`
	// AppCompose lists the compose hashes with a manifest in app-compose/.
	AppCompose []string `json:"app_compose"`
}

// IndexRecord is one record: <cert_sha256>/<quote_sha256>/ under the domain.
type IndexRecord struct {
	CertSHA256  string    `json:"cert_sha256"`
	QuoteSHA256 string    `json:"quote_sha256"`
	SPKISHA256  string    `json:"spki_sha256"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	FirstSeen   time.Time `json:"first_seen"`
	// ComposeHash is what the quote claims, read without checking its signature;
	// empty when it cannot be read.
	ComposeHash string `json:"compose_hash,omitempty"`
	// Collateral names the files in collateral/, oldest first.
	Collateral []string `json:"collateral"`
	// Timestamps names the files in timestamps/, oldest first; omitted when none.
	Timestamps []string `json:"timestamps,omitempty"`
}

const indexVersion = 1

// BuildIndex derives the index for domain from what is on file. It fails when
// Load does, so an index is never written over an archive that does not check.
func BuildIndex(root, platform, domain string) (*Index, error) {
	entries, err := Load(root, platform, domain)
	if err != nil {
		return nil, err
	}
	idx := &Index{Version: indexVersion, Platform: platform, Domain: domain,
		Records: []IndexRecord{}, AppCompose: []string{}}
	for _, e := range entries {
		r, err := indexRecord(e)
		if err != nil {
			return nil, err
		}
		idx.Records = append(idx.Records, r)
	}
	sort.Slice(idx.Records, func(i, j int) bool {
		a, b := idx.Records[i], idx.Records[j]
		if !a.NotBefore.Equal(b.NotBefore) {
			return a.NotBefore.Before(b.NotBefore)
		}
		if a.CertSHA256 != b.CertSHA256 {
			return a.CertSHA256 < b.CertSHA256
		}
		return a.QuoteSHA256 < b.QuoteSHA256
	})
	ents, err := os.ReadDir(filepath.Join(DomainDir(root, platform, domain), AppComposeDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range ents { // Load has checked every name is the file's SHA-256
		if !strings.HasPrefix(e.Name(), ".") {
			idx.AppCompose = append(idx.AppCompose, strings.TrimSuffix(e.Name(), ".json"))
		}
	}
	return idx, nil
}

func indexRecord(e Entry) (IndexRecord, error) {
	s := e.Summary
	r := IndexRecord{CertSHA256: s.CertSHA256, QuoteSHA256: s.QuoteSHA256, SPKISHA256: s.SPKISHA256,
		NotBefore: s.NotBefore.UTC(), NotAfter: s.NotAfter.UTC(), Collateral: []string{}}
	seen, err := FirstSeen(e.Dir)
	if err != nil {
		return r, err
	}
	r.FirstSeen = seen.UTC()
	if qb, err := os.ReadFile(filepath.Join(e.Dir, "bundle", bundle.QuoteName)); err != nil {
		return r, err
	} else if qj, err := tdx.ParseQuoteJSON(qb); err == nil {
		if h, err := qj.ComposeHash(); err == nil {
			r.ComposeHash = hex.EncodeToString(h[:])
		}
	}
	ents, err := os.ReadDir(filepath.Join(e.Dir, CollateralDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return r, err
	}
	for _, c := range ents { // ReadDir sorts by name, and the names are UTC times
		if !c.IsDir() && strings.HasSuffix(c.Name(), ".json") && !strings.HasPrefix(c.Name(), ".") {
			r.Collateral = append(r.Collateral, c.Name())
		}
	}
	r.Timestamps = timestampNames(e.Dir)
	return r, nil
}

// Marshal encodes the index. The same records always encode to the same bytes, so
// an unchanged archive leaves index.json unchanged.
func (idx *Index) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteIndex rewrites the domain's index.json when it differs from what is on file,
// and reports whether it did.
func WriteIndex(root, platform, domain string) (changed bool, err error) {
	idx, err := BuildIndex(root, platform, domain)
	if err != nil {
		return false, err
	}
	if len(idx.Records) == 0 {
		return false, nil
	}
	b, err := idx.Marshal()
	if err != nil {
		return false, err
	}
	dst := filepath.Join(DomainDir(root, platform, domain), IndexName)
	if old, err := os.ReadFile(dst); err == nil && bytes.Equal(old, b) {
		return false, nil
	}
	return true, writeFile(dst, b)
}

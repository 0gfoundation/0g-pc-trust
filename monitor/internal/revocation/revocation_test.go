package revocation

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/revocation/revtest"
)

const domain = "gw.example.com"

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

type certs = []*x509.Certificate

func TestReadRefusesWhatDoesNotShowARevocation(t *testing.T) {
	ca, other := revtest.New(t, now), revtest.New(t, now)
	leaf := ca.Leaf(domain, 7)
	chain := certs{ca.Intermediate, ca.Root}
	crl := ca.CRL(now, ca.Entry(ca.Leaf(domain, 6), 4), ca.Entry(leaf, 5))

	ev, err := Read(leaf, chain, crl)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Reason != "cessationOfOperation" || !ev.RevokedAt.Equal(now.Add(-2*time.Hour)) || ev.Serial != "7" {
		t.Fatalf("read %+v", ev.Summary)
	}

	indirect := ca.Entry(ca.Leaf(domain, 6), 5)
	indirect.ExtraExtensions = []pkix.Extension{{Id: oidCertificateIssuer, Critical: true, Value: []byte{0x30, 0}}}
	for name, c := range map[string]struct {
		chain certs
		crl   []byte
		is    error
	}{
		"not listed":                    {chain, ca.CRL(now, ca.Entry(ca.Leaf(domain, 6), 5)), ErrNotListed},
		"removed from the CRL":          {chain, ca.CRL(now, ca.Entry(leaf, 8)), ErrNotListed},
		"another CA of the same name's": {chain, other.CRL(now, other.Entry(leaf, 5)), nil},
		"an indirect CRL":               {chain, ca.CRL(now, indirect, ca.Entry(leaf, 5)), nil},
		"not a CRL":                     {chain, []byte("not a CRL"), nil},
		"another CA's certificate":      {certs{other.Intermediate, other.Root}, other.CRL(now, other.Entry(leaf, 5)), nil},
		"a chain that does not link":    {certs{ca.Intermediate, other.Root}, crl, nil},
		"no issuer":                     {nil, crl, nil},
	} {
		if ev, err := Read(leaf, c.chain, c.crl); err == nil || c.is != nil && !errors.Is(err, c.is) || c.is == nil && errors.Is(err, ErrNotListed) {
			t.Errorf("%s: %+v, %v", name, ev, err)
		}
	}
}

func TestFetchAsksOnlyForACertificateOfATrustedCA(t *testing.T) {
	ca := revtest.New(t, now)
	leaf := ca.Leaf(domain, 7)
	ca.Body = ca.CRL(now, ca.Entry(leaf, 5))
	f := &Fetcher{Roots: ca.Roots}
	ctx := context.Background()

	key := revtest.Key(t)
	forged := revtest.Sign(t, ca.LeafTemplate(domain, 7), nil, key, key)
	if _, _, err := f.Fetch(ctx, forged, []certs{{forged, ca.Intermediate, ca.Root}}, now); err == nil || ca.Hits != 0 {
		t.Fatalf("a self-signed certificate: %v, %d requests", err, ca.Hits)
	}
	// One chain that is no use does not spoil another. A second certificate of the
	// same CRL does not ask for it again.
	for i := 0; i < 2; i++ {
		ev, src, err := f.Fetch(ctx, leaf, []certs{{leaf, forged}, {leaf, ca.Intermediate}}, now)
		if err != nil || src != ca.URL || len(ev.Chain) != 2 || !ev.Chain[1].Equal(ca.Root) {
			t.Fatalf("%+v, %q, %v", ev, src, err)
		}
	}
	if ca.Hits != 1 {
		t.Fatalf("%d requests for one CRL", ca.Hits)
	}
}

func TestFetchRefusesARedirectAndAnOldCRL(t *testing.T) {
	ca := revtest.New(t, now)
	leaf := ca.Leaf(domain, 7)
	ca.Body = ca.CRL(now.AddDate(0, 0, -8), ca.Entry(leaf, 5))
	if ev, _, err := (&Fetcher{Roots: ca.Roots}).Fetch(context.Background(), leaf, []certs{{ca.Intermediate}}, now); err == nil {
		t.Fatalf("a CRL past its nextUpdate: %+v", ev)
	}
	ca.Body = ca.CRL(now, ca.Entry(leaf, 5))
	redirect := httptest.NewServer(http.RedirectHandler(ca.URL, http.StatusFound))
	defer redirect.Close()
	ca.URL = redirect.URL
	hits := ca.Hits
	if ev, _, err := (&Fetcher{Roots: ca.Roots}).Fetch(context.Background(), ca.Leaf(domain, 7), []certs{{ca.Intermediate}}, now); err == nil || ca.Hits != hits {
		t.Fatalf("a redirect: %+v, %v", ev, err)
	}
}

func TestLoadRefusesAChangedRecord(t *testing.T) {
	ca, other := revtest.New(t, now), revtest.New(t, now)
	leaf := ca.Leaf(domain, 7)
	crl := ca.CRL(now, ca.Entry(leaf, 5))
	ev, err := Read(leaf, certs{ca.Intermediate, ca.Root}, crl)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]struct {
		file string
		b    []byte
	}{
		"nothing":             {},
		"another CRL":         {CRLName, ca.CRL(now, ca.Entry(leaf, 1))},
		"another certificate": {CertName, ca.Leaf(domain, 7).Raw},
		"another chain":       {ChainName, revtest.PEM(other.Intermediate, other.Root)},
		"no first_seen":       {MetaName, []byte("{}")},
		"a false timestamp":   {TimestampDir + "/20261224T120000Z.sigstore.json", []byte("{}")},
	} {
		root := t.TempDir()
		dir, wrote, err := Store(root, domain, ev, ca.URL, now)
		if err != nil || !wrote {
			t.Fatal(err)
		}
		if _, err := WriteIndex(root, domain); err != nil {
			t.Fatal(err)
		}
		if change.file == "" {
			entries, bad, err := Load(root, domain)
			if err != nil || len(bad) != 0 || len(entries) != 1 || entries[0].Summary != ev.Summary || !entries[0].FirstSeen.Equal(now) || entries[0].Source != ca.URL {
				t.Fatalf("%+v, %v, %v", entries, bad, err)
			}
			if changed, err := WriteIndex(root, domain); changed || err != nil {
				t.Fatalf("the index changed with nothing new: %v", err)
			}
			continue
		}
		p := filepath.Join(dir, change.file)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, change.b, 0o644); err != nil {
			t.Fatal(err)
		}
		if entries, bad, err := Load(root, domain); err != nil || len(entries) != 0 || len(bad) != 1 {
			t.Errorf("%s: %+v, %v, %v", name, entries, bad, err)
		}
		// The index goes on listing the revocation, and says what is wrong.
		if _, err := WriteIndex(root, domain); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(DomainDir(root, domain), IndexName))
		var idx index
		if err != nil || json.Unmarshal(b, &idx) != nil {
			t.Fatal(err)
		}
		if len(idx.Records) != 1 || idx.Records[0].Summary != ev.Summary || idx.Records[0].Problem == "" || strings.Contains(string(b), root) {
			t.Errorf("%s: index is %s", name, b)
		}
		// An index that does not parse may be the last to list it: it is not replaced.
		p = filepath.Join(DomainDir(root, domain), IndexName)
		if err := os.WriteFile(p, []byte("{"), 0o644); err != nil {
			t.Fatal(err)
		}
		if changed, err := WriteIndex(root, domain); changed || err == nil {
			t.Errorf("%s: replaced a damaged index, %v", name, err)
		}
	}
}

// A CRL that would not list the certificate even if it were revoked must not read as
// "not revoked": the caller says nothing in that case.
func TestFetchTakesNotListedOnlyFromTheRightCRL(t *testing.T) {
	ca := revtest.New(t, now)
	leaf := ca.Leaf(domain, 7)
	shard := revtest.IssuingDistributionPoint(t, ca.URL)
	other := revtest.IssuingDistributionPoint(t, ca.URL+"2")
	for name, c := range map[string]struct {
		crl       []byte
		notListed bool
	}{
		"current":           {ca.CRL(now), true},
		"no shard named":    {ca.CRLWith(now, nil), true},
		"past nextUpdate":   {ca.CRL(now.AddDate(0, 0, -8)), false},
		"from the future":   {ca.CRL(now.Add(2 * time.Hour)), false},
		"another shard":     {ca.CRLWith(now, []pkix.Extension{other}), false},
		"a delta CRL":       {ca.CRLWith(now, []pkix.Extension{shard, {Id: oidDeltaCRLIndicator, Critical: true, Value: []byte{2, 1, 1}}}), false},
		"only for CA certs": {ca.CRLWith(now, []pkix.Extension{{Id: oidIssuingDistributionPoint, Critical: true, Value: []byte{0x30, 3, 0x82, 1, 0xff}}}), false},
	} {
		ca.Body = c.crl
		ev, _, err := (&Fetcher{Roots: ca.Roots}).Fetch(context.Background(), leaf, []certs{{ca.Intermediate}}, now)
		if err == nil || errors.Is(err, ErrNotListed) != c.notListed {
			t.Errorf("%s: %+v, %v", name, ev, err)
		}
	}
	// One that does list it shows the revocation, whichever shard it is.
	ca.Body = ca.CRLWith(now, []pkix.Extension{other}, ca.Entry(leaf, 5))
	if _, _, err := (&Fetcher{Roots: ca.Roots}).Fetch(context.Background(), leaf, []certs{{ca.Intermediate}}, now); err != nil {
		t.Errorf("listed on another shard: %v", err)
	}
}

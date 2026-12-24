// Package revtest is a certificate authority for tests: a root, an intermediate that
// issues certificates and CRLs, and a server for the CRL.
package revtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// CA is the authority. Now is the time its certificates and CRLs are made for.
type CA struct {
	Root, Intermediate *x509.Certificate
	Roots              *x509.CertPool
	Now                time.Time
	// Body is what the server answers with; empty is an error status. Hits counts the
	// requests.
	Body []byte
	Hits int
	URL  string

	t   *testing.T
	key *ecdsa.PrivateKey
}

// New makes a CA and starts its server.
func New(t *testing.T, now time.Time) *CA {
	t.Helper()
	ca := &CA{t: t, Now: now, Roots: x509.NewCertPool()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ca.Hits++
		if len(ca.Body) == 0 {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Write(ca.Body)
	}))
	t.Cleanup(srv.Close)
	ca.URL = srv.URL + "/1.crl"
	rootKey := Key(t)
	ca.key = Key(t)
	authority := func(name string, serial int64) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	}
	ca.Root = Sign(t, authority("Test Root", 1), nil, rootKey, rootKey)
	ca.Intermediate = Sign(t, authority("Test Intermediate", 2), ca.Root, ca.key, rootKey)
	ca.Roots.AddCert(ca.Root)
	return ca
}

// Key makes a private key.
func Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Sign makes the certificate tmpl describes for key; with parent nil it is self-signed.
func Sign(t *testing.T, tmpl, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// LeafTemplate describes a certificate for domain that names the CA's CRL.
func (ca *CA) LeafTemplate(domain string, serial int64) *x509.Certificate {
	return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: ca.Now.AddDate(0, 0, -10), NotAfter: ca.Now.AddDate(0, 0, 80), CRLDistributionPoints: []string{ca.URL}}
}

// Leaf issues a certificate for domain.
func (ca *CA) Leaf(domain string, serial int64) *x509.Certificate {
	ca.t.Helper()
	return Sign(ca.t, ca.LeafTemplate(domain, serial), ca.Intermediate, Key(ca.t), ca.key)
}

// CRL signs a CRL issued an hour before now that lists entries. Like Let's Encrypt's, it
// names the URL it is served from.
func (ca *CA) CRL(now time.Time, entries ...x509.RevocationListEntry) []byte {
	ca.t.Helper()
	return ca.CRLWith(now, []pkix.Extension{IssuingDistributionPoint(ca.t, ca.URL)}, entries...)
}

// IssuingDistributionPoint is the extension of a CRL shard served from url.
func IssuingDistributionPoint(t *testing.T, url string) pkix.Extension {
	t.Helper()
	var v struct {
		DistributionPoint struct {
			FullName []asn1.RawValue `asn1:"tag:0"`
		} `asn1:"tag:0"`
		OnlyUserCerts bool `asn1:"tag:1"`
	}
	v.DistributionPoint.FullName = []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(url)}}
	v.OnlyUserCerts = true
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: b}
}

// CRLWith is CRL with these extensions.
func (ca *CA) CRLWith(now time.Time, ext []pkix.Extension, entries ...x509.RevocationListEntry) []byte {
	ca.t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(now.Unix()),
		ThisUpdate: now.Add(-time.Hour), NextUpdate: now.AddDate(0, 0, 7), RevokedCertificateEntries: entries, ExtraExtensions: ext}, ca.Intermediate, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	return der
}

// Entry revokes leaf two hours before the CA's Now, for reason.
func (ca *CA) Entry(leaf *x509.Certificate, reason int) x509.RevocationListEntry {
	return x509.RevocationListEntry{SerialNumber: leaf.SerialNumber, RevocationTime: ca.Now.Add(-2 * time.Hour), ReasonCode: reason}
}

// PEM encodes certificates as a chain file.
func PEM(certs ...*x509.Certificate) []byte {
	var b bytes.Buffer
	for _, c := range certs {
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.Bytes()
}

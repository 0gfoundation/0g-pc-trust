//go:build ignore

// Writes cases.json: certificates and CRLs from test CAs, and what pcverify's own
// revocation check (0g-pc-e2ee client/evidence, GATEWAY-EVIDENCE.md §6.4) concludes
// for each. Both SDKs must conclude the same (sdk/node/test/revocation.test.js,
// sdk/python/tests/test_revocation.py).
//
// Run it after changing a case or moving web.yml's PCVERIFY_REF, in the client module of
// a 0g-pc-e2ee checkout at that commit. The keys are new each time, so the whole file changes:
//
//	cd <0g-pc-e2ee>/client && go run <here>/main.go <here>/cases.json
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
)

const crlURL = "http://crl.example/90.crl"

var (
	now       = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	revokedAt = now.Add(-2 * time.Hour)
	serial    = big.NewInt(0x1234)
	day       = 24 * time.Hour
	big20, _  = new(big.Int).SetString("f123456789abcdef0123456789abcdef012345", 16) // its top bit is set
)

type want struct {
	State      string `json:"state"`
	URL        string `json:"url,omitempty"`
	Reason     string `json:"reason,omitempty"`
	RevokedAt  string `json:"revoked_at,omitempty"`
	ThisUpdate string `json:"this_update,omitempty"`
	NextUpdate string `json:"next_update,omitempty"`
	Fetched    int    `json:"fetched"` // how many requests were made
}

// testCase is one case. Chain is the certificate file, leaf first. The CRL's URL
// answers Status with CRL as its body.
type testCase struct {
	Name   string   `json:"name"`
	Chain  [][]byte `json:"chain"`
	Roots  [][]byte `json:"roots"`
	Status int      `json:"status"`
	CRL    []byte   `json:"crl"`
	Want   want     `json:"want"`
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

type ca struct {
	key  crypto.Signer
	cert *x509.Certificate
}

func ec() crypto.Signer { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) }

func template(name string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: must(rand.Int(rand.Reader, big.NewInt(1<<62))),
		Subject:      pkix.Name{Organization: []string{"Test CA"}, CommonName: name},
		NotBefore:    now.Add(-365 * day), NotAfter: now.Add(365 * day),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

// newCA is a CA certificate for key, signed by parent (nil: itself), after edit.
func newCA(name string, parent *ca, key crypto.Signer, edit func(*x509.Certificate)) *ca {
	t := template(name)
	if edit != nil {
		edit(t)
	}
	if t.SubjectKeyId == nil {
		id := sha256.Sum256(must(x509.MarshalPKIXPublicKey(key.Public())))
		t.SubjectKeyId = id[:20]
	}
	signer, over := key, t
	if parent != nil {
		signer, over = parent.key, parent.cert
	}
	return &ca{key, must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, t, over, key.Public(), signer))))}
}

func (c *ca) leaf(edit func(*x509.Certificate)) *x509.Certificate {
	t := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "gateway.example"}, DNSNames: []string{"gateway.example"},
		NotBefore: now.Add(-day), NotAfter: now.Add(89 * day),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CRLDistributionPoints: []string{crlURL},
	}
	if edit != nil {
		edit(t)
	}
	return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, t, c.cert, ec().Public(), c.key))))
}

func (c *ca) crl(edit func(*x509.RevocationList)) []byte {
	l := &x509.RevocationList{Number: big.NewInt(7), ThisUpdate: now.Add(-6 * time.Hour), NextUpdate: now.Add(9 * day)}
	if edit != nil {
		edit(l)
	}
	cert := *c.cert // CreateRevocationList refuses a certificate without the right to sign CRLs
	cert.KeyUsage |= x509.KeyUsageCRLSign
	return must(x509.CreateRevocationList(rand.Reader, l, &cert, c.key))
}

func entries(es ...x509.RevocationListEntry) func(*x509.RevocationList) {
	return func(l *x509.RevocationList) { l.RevokedCertificateEntries = es }
}

func entry(s *big.Int, reason int) x509.RevocationListEntry {
	return x509.RevocationListEntry{SerialNumber: s, RevocationTime: revokedAt, ReasonCode: reason}
}

func ext(critical bool, value []byte, oid ...int) func(*x509.RevocationList) {
	return func(l *x509.RevocationList) {
		l.ExtraExtensions = append(l.ExtraExtensions, pkix.Extension{Id: oid, Critical: critical, Value: value})
	}
}

func der(tag byte, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	if len(body) > 127 {
		log.Fatal("der: long form is not needed here")
	}
	return append([]byte{tag, byte(len(body))}, body...)
}

// idp is an issuing distribution point naming uris (nil: no distribution point), then
// the given fields.
func idp(uris []string, fields ...[]byte) func(*x509.RevocationList) {
	var parts [][]byte
	if uris != nil {
		var names [][]byte
		for _, u := range uris {
			names = append(names, der(0x86, []byte(u)))
		}
		parts = append(parts, der(0xa0, der(0xa0, names...)))
	}
	return ext(true, der(0x30, append(parts, fields...)...), 2, 5, 29, 28)
}

// withoutNextUpdate is crl signed again without its nextUpdate, which
// x509.CreateRevocationList does not write.
func (c *ca) withoutNextUpdate() []byte {
	var l pkix.CertificateList
	must(asn1.Unmarshal(c.crl(nil), &l))
	l.TBSCertList.Raw, l.TBSCertList.NextUpdate = nil, time.Time{}
	tbs := must(asn1.Marshal(l.TBSCertList))
	h := crypto.SHA256.New()
	h.Write(tbs)
	sig := must(c.key.Sign(rand.Reader, h.Sum(nil), crypto.SHA256))
	return must(asn1.Marshal(struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, l.SignatureAlgorithm, asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}}))
}

type transport struct {
	status int
	body   []byte
	n      int
}

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.n++
	h := http.Header{}
	if t.status == http.StatusFound {
		h.Set("Location", "http://crl.example/elsewhere.crl")
	}
	return &http.Response{StatusCode: t.status, Status: http.StatusText(t.status), Header: h, Body: io.NopCloser(bytes.NewReader(t.body)), Request: r}, nil
}

func judge(c *testCase) {
	pool, chain := x509.NewCertPool(), []*x509.Certificate{}
	for _, b := range c.Roots {
		pool.AddCert(must(x509.ParseCertificate(b)))
	}
	for _, b := range c.Chain {
		chain = append(chain, must(x509.ParseCertificate(b)))
	}
	tr := &transport{status: c.Status, body: c.CRL}
	check := evidence.NewRevocationChecker(evidence.RevocationOptions{
		Client: &http.Client{Transport: tr}, Roots: pool, Now: func() time.Time { return now }})
	rc := check(context.Background(), chain[0], [][]*x509.Certificate{chain[1:]})
	at := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	c.Want = want{string(rc.State), rc.URL, rc.Reason, at(rc.RevokedAt), at(rc.ThisUpdate), at(rc.NextUpdate), tr.n}
	log.Printf("%-52s %-12s %s", c.Name, rc.State, rc.Detail)
}

func main() {
	log.SetFlags(0)
	if len(os.Args) != 2 {
		log.Fatal("usage: main.go <cases.json>")
	}
	var cases []testCase
	add := func(name string, status int, crl []byte, roots []*ca, chain ...*x509.Certificate) {
		c := testCase{Name: name, Status: status, CRL: crl}
		for _, r := range roots {
			c.Roots = append(c.Roots, r.cert.Raw)
		}
		for _, x := range chain {
			c.Chain = append(c.Chain, x.Raw)
		}
		judge(&c)
		cases = append(cases, c)
	}
	root := newCA("Root", nil, ec(), nil)
	inter := newCA("Issuer", root, ec(), nil)
	leaf := inter.leaf(nil)
	roots := []*ca{root}
	mine := entries(entry(serial, 5))

	// The CRL.
	crl := func(name string, b []byte) { add(name, 200, b, roots, leaf, inter.cert) }
	crl("not listed", inter.crl(entries(entry(big.NewInt(0x9999), 1))))
	crl("an empty CRL", inter.crl(nil))
	for _, r := range []int{0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 42} {
		crl("listed, reason "+big.NewInt(int64(r)).String(), inter.crl(entries(entry(big.NewInt(1), 3), entry(serial, r))))
	}
	crl("listed twice", inter.crl(entries(entry(serial, 4), entry(serial, 1))))
	crl("listed, revocation time in the future", inter.crl(entries(x509.RevocationListEntry{SerialNumber: serial, RevocationTime: now.Add(day)})))
	crl("shard names this URL", inter.crl(idp([]string{crlURL}, []byte{0x81, 1, 0xff})))
	crl("shard names this URL among others", inter.crl(idp([]string{"http://crl.example/a", crlURL})))
	crl("shard names another URL", inter.crl(idp([]string{"http://crl.example/91.crl"}, []byte{0x81, 1, 0xff})))
	crl("another shard, listed", inter.crl(func(l *x509.RevocationList) { mine(l); idp([]string{"http://crl.example/91.crl"})(l) }))
	crl("shard names no URL", inter.crl(idp(nil, []byte{0x81, 1, 0xff})))
	crl("shard names an empty list", inter.crl(idp([]string{}, []byte{0x81, 1, 0xff})))
	crl("indirect", inter.crl(idp([]string{crlURL}, []byte{0x84, 1, 0xff})))
	crl("some reasons only", inter.crl(idp([]string{crlURL}, []byte{0x83, 2, 0x07, 0x80})))
	crl("CA certificates only", inter.crl(idp([]string{crlURL}, []byte{0x82, 1, 0xff})))
	crl("attribute certificates only", inter.crl(idp([]string{crlURL}, []byte{0x85, 1, 0xff})))
	crl("relative name", inter.crl(ext(true, []byte{0x30, 0x04, 0xa0, 0x02, 0xa1, 0x00}, 2, 5, 29, 28)))
	crl("malformed shard", inter.crl(ext(true, []byte{0x30, 0x01}, 2, 5, 29, 28)))
	crl("delta", inter.crl(ext(true, []byte{0x02, 0x01, 0x05}, 2, 5, 29, 27)))
	crl("unknown critical extension", inter.crl(ext(true, []byte{0x05, 0x00}, 1, 2, 3, 4)))
	crl("unknown extension", inter.crl(ext(false, []byte{0x05, 0x00}, 1, 2, 3, 4)))
	dates := func(this, next time.Duration) func(*x509.RevocationList) {
		return func(l *x509.RevocationList) { l.ThisUpdate, l.NextUpdate = now.Add(this), now.Add(next) }
	}
	crl("stale", inter.crl(dates(-10*day, -time.Hour)))
	crl("stale, listed", inter.crl(func(l *x509.RevocationList) { mine(l); dates(-10*day, -time.Hour)(l) }))
	crl("nextUpdate is now", inter.crl(dates(-day, 0)))
	crl("from the future", inter.crl(dates(6*time.Minute, day)))
	crl("from the future, within the clock skew", inter.crl(dates(4*time.Minute, day)))
	crl("no nextUpdate", inter.withoutNextUpdate())
	crl("same name, another key", newCA("Issuer", root, ec(), nil).crl(nil))
	renamed := *inter.cert
	renamed.RawSubject, renamed.Subject = nil, pkix.Name{CommonName: "Another"}
	crl("another name, same key", (&ca{cert: &renamed, key: inter.key}).crl(nil))
	crl("another issuer", newCA("Another", root, ec(), nil).crl(nil))
	crl("signed by the root", root.crl(nil))
	good := inter.crl(mine)
	flip := func(at int) []byte { b := bytes.Clone(good); b[at] ^= 1; return b }
	crl("a changed signature", flip(len(good)-1))
	crl("a changed serial number", bytes.Replace(good, []byte{2, 2, 0x12, 0x34}, []byte{2, 2, 0x12, 0x35}, 1))
	crl("truncated", good[:len(good)-5])
	crl("trailing data", append(bytes.Clone(good), 0, 1, 2))
	crl("not a CRL", []byte("not a CRL"))
	crl("empty", []byte{})
	add("not found", 404, good, roots, leaf, inter.cert)
	add("a redirect", 302, good, roots, leaf, inter.cert)

	// Signature algorithms.
	for _, k := range []struct {
		name string
		key  crypto.Signer
	}{
		{"RSA", must(rsa.GenerateKey(rand.Reader, 2048))},
		{"P-384", must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))},
		{"P-521", must(ecdsa.GenerateKey(elliptic.P521(), rand.Reader))},
		{"Ed25519", ed25519Key()},
	} {
		c := newCA("Issuer", nil, k.key, nil)
		add("signed with "+k.name, 200, c.crl(mine), []*ca{c}, c.leaf(nil), c.cert)
	}
	rsaCA := newCA("Issuer", nil, must(rsa.GenerateKey(rand.Reader, 2048)), nil)
	for _, a := range []x509.SignatureAlgorithm{x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA1WithRSA} {
		add("signed with "+a.String(), 200, rsaCA.crl(func(l *x509.RevocationList) { mine(l); l.SignatureAlgorithm = a }), []*ca{rsaCA}, rsaCA.leaf(nil), rsaCA.cert)
	}

	// The certificate.
	with := func(name string, b []byte, edit func(*x509.Certificate)) {
		add(name, 200, b, roots, inter.leaf(edit), inter.cert)
	}
	with("expired certificate", good, func(t *x509.Certificate) { t.NotAfter = now.Add(-time.Hour) })
	with("notAfter is now", good, func(t *x509.Certificate) { t.NotAfter = now })
	with("certificate not valid yet", good, func(t *x509.Certificate) { t.NotBefore = now.Add(time.Hour) })
	with("names no CRL", good, func(t *x509.Certificate) { t.CRLDistributionPoints = nil })
	with("names an ldap CRL only", good, func(t *x509.Certificate) { t.CRLDistributionPoints = []string{"ldap://crl.example/90"} })
	with("names an ldap CRL first", good, func(t *x509.Certificate) { t.CRLDistributionPoints = []string{"ldap://crl.example/90", crlURL} })
	with("names an https CRL", good, func(t *x509.Certificate) { t.CRLDistributionPoints = []string{"https://crl.example/90.crl"} })
	with("a long serial number, listed", inter.crl(entries(entry(big20, 1))), func(t *x509.Certificate) { t.SerialNumber = big20 })
	with("a long serial number, not listed", inter.crl(entries(entry(new(big.Int).Rsh(big20, 8), 1))), func(t *x509.Certificate) { t.SerialNumber = big20 })

	// The issuer.
	add("the root issued it", 200, root.crl(mine), roots, root.leaf(nil))
	add("the root is in the file too", 200, good, roots, leaf, inter.cert, root.cert)
	add("no issuer in the file", 200, good, roots, leaf)
	add("no roots", 200, good, nil, leaf, inter.cert, root.cert)
	add("another CA is trusted", 200, good, []*ca{newCA("Root", nil, ec(), nil)}, leaf, inter.cert, root.cert)
	mid := newCA("Middle", root, ec(), nil)
	deep := newCA("Issuer", mid, ec(), nil)
	add("two certificates to the root", 200, deep.crl(mine), roots, deep.leaf(nil), deep.cert, mid.cert)
	add("two certificates to the root, out of order", 200, deep.crl(mine), roots, deep.leaf(nil), mid.cert, deep.cert)
	add("two certificates to the root, one missing", 200, deep.crl(mine), roots, deep.leaf(nil), deep.cert)
	cross := newCA("Root", newCA("Old Root", nil, ec(), nil), root.key, nil)
	add("the root, cross-signed by another, in the file", 200, good, roots, leaf, inter.cert, cross.cert)
	issuer := func(name string, edit func(*x509.Certificate)) {
		c := newCA("Issuer", root, ec(), edit)
		add(name, 200, c.crl(mine), roots, c.leaf(nil), c.cert)
	}
	issuer("expired issuer", func(t *x509.Certificate) { t.NotAfter = now.Add(-time.Hour) })
	issuer("issuer not valid yet", func(t *x509.Certificate) { t.NotBefore = now.Add(time.Hour) })
	issuer("issuer may not sign CRLs", func(t *x509.Certificate) { t.KeyUsage = x509.KeyUsageCertSign })
	issuer("issuer without a key usage", func(t *x509.Certificate) { t.KeyUsage = 0 })
	issuer("issuer may not sign certificates", func(t *x509.Certificate) { t.KeyUsage = x509.KeyUsageCRLSign })
	issuer("issuer is not a CA", func(t *x509.Certificate) { t.IsCA = false })
	short := newCA("Middle", root, ec(), func(t *x509.Certificate) { t.MaxPathLenZero = true })
	under := newCA("Issuer", short, ec(), nil)
	add("a path longer than its CA allows", 200, under.crl(mine), roots, under.leaf(nil), under.cert, short.cert)
	add("a path as long as its CA allows", 200, short.crl(mine), roots, short.leaf(nil), short.cert)
	oldRoot := newCA("Root", nil, ec(), func(t *x509.Certificate) { t.NotAfter = now.Add(-time.Hour) })
	add("expired root", 200, oldRoot.crl(mine), []*ca{oldRoot}, oldRoot.leaf(nil))
	// The CA's name and public key, without its right to sign CRLs, from someone else.
	attacker := newCA("Attacker", nil, ec(), nil)
	forged := newCA("Issuer", attacker, inter.key, func(t *x509.Certificate) { t.KeyUsage = x509.KeyUsageCertSign })
	add("a forged issuer before the real one", 200, good, roots, leaf, forged.cert, inter.cert)
	decoy := newCA("Issuer", attacker, ec(), func(t *x509.Certificate) { t.SubjectKeyId = inter.cert.SubjectKeyId })
	add("another key under the issuer's identifier before the real one", 200, good, roots, leaf, decoy.cert, inter.cert)
	add("a forged issuer only", 200, good, roots, leaf, forged.cert, attacker.cert)
	// The CA's name and another key, and a CRL made with it.
	other := newCA("Issuer", attacker, ec(), nil)
	add("a CRL from a CA of the same name in the file", 200, other.crl(nil), roots, leaf, other.cert, inter.cert)

	out := must(json.MarshalIndent(struct {
		Now   string     `json:"now"`
		Cases []testCase `json:"cases"`
	}{now.Format(time.RFC3339), cases}, "", " "))
	if err := os.WriteFile(os.Args[1], append(out, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
}

func ed25519Key() crypto.Signer {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	return must(k, err)
}

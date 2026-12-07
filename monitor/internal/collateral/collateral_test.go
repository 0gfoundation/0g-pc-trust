package collateral

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeTransport answers by full URL and records what was requested.
type fakeTransport struct {
	pages map[string]fakePage
	asked []string
}

type fakePage struct {
	status int
	header http.Header
	body   string
}

func (f *fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	u := r.URL.String()
	f.asked = append(f.asked, u)
	p, ok := f.pages[u]
	if !ok {
		p = fakePage{status: http.StatusNotFound}
	}
	h := p.header
	if h == nil {
		h = http.Header{}
	}
	return &http.Response{StatusCode: p.status, Status: http.StatusText(p.status), Header: h,
		Body: io.NopCloser(strings.NewReader(p.body)), Request: r}, nil
}

// issuerChain returns a URL-encoded PEM chain whose root names crlURLs, the shape
// Intel PCS puts in its *-Issuer-Chain headers.
func issuerChain(t *testing.T, crlURLs ...string) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, CRLDistributionPoints: crlURLs}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	inter := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return url.QueryEscape(string(inter) + string(inter)) // intermediate, then root
}

func TestCapture(t *testing.T) {
	const rootCRL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
	chain := issuerChain(t, "https://unreachable.example/root.crl", rootCRL)
	ok := func(name, body string) fakePage {
		return fakePage{status: 200, body: body, header: http.Header{name: {chain}, "Date": {"x"}}}
	}
	ft := &fakeTransport{pages: map[string]fakePage{
		"https://pccs.example/tdx/certification/v4/tcb?fmspc=20a06f000000":          ok("Tcb-Info-Issuer-Chain", `{"tcbInfo":{}}`),
		"https://pccs.example/tdx/certification/v4/qe/identity":                     ok("Sgx-Enclave-Identity-Issuer-Chain", `{"enclaveIdentity":{}}`),
		"https://pccs.example/sgx/certification/v4/pckcrl?ca=platform&encoding=der": ok("Sgx-Pck-Crl-Issuer-Chain", "crl"),
		rootCRL: {status: 200, body: "root crl"},
	}}
	f := &Fetcher{HTTP: &http.Client{Transport: ft}, Mirror: "https://pccs.example/"}
	now := time.Date(2026, 12, 7, 5, 56, 53, 123, time.UTC)
	c, err := f.Capture(context.Background(), "20a06f000000", "platform", now)
	if err != nil {
		t.Fatalf("Capture: %v (asked %v)", err, ft.asked)
	}
	want := []string{
		"https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=20a06f000000",
		"https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity",
		"https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=platform&encoding=der",
		rootCRL,
	}
	if len(c.Responses) != len(want) {
		t.Fatalf("captured %d responses, want %d", len(c.Responses), len(want))
	}
	for i, r := range c.Responses {
		if r.URL != want[i] {
			t.Errorf("response %d recorded under %s, want %s", i, r.URL, want[i])
		}
		if _, dated := r.Headers["Date"]; dated {
			t.Errorf("response %d kept a header that is not an issuer chain", i)
		}
	}
	if c.Responses[0].Source != "https://pccs.example/tdx/certification/v4/tcb?fmspc=20a06f000000" {
		t.Errorf("TCB Info fetched from %s, want the mirror", c.Responses[0].Source)
	}
	if c.Responses[0].Headers["Tcb-Info-Issuer-Chain"] != chain {
		t.Error("TCB Info issuer chain not kept verbatim")
	}
	if c.Responses[3].Source != rootCRL {
		t.Errorf("root CRL fetched from %s, want Intel's own host", c.Responses[3].Source)
	}
	if got := c.FileName(); got != "20261207T055653Z.json" {
		t.Errorf("FileName = %s", got)
	}
	b, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	resp0 := back["responses"].([]any)[0].(map[string]any)
	if resp0["body_base64"] != "eyJ0Y2JJbmZvIjp7fX0=" {
		t.Errorf("body_base64 = %v", resp0["body_base64"])
	}
}

func TestCaptureFailsWhenAnItemIsMissing(t *testing.T) {
	ft := &fakeTransport{pages: map[string]fakePage{}}
	f := &Fetcher{HTTP: &http.Client{Transport: ft}}
	if _, err := f.Capture(context.Background(), "20a06f000000", "platform", time.Now()); err == nil {
		t.Fatal("Capture succeeded with nothing to fetch")
	}
}

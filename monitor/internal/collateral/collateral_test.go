package collateral

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// The fixture is a real capture from Intel PCS for FMSPC 20a06f000000 (platform
// CA), taken 2026-12-07; every item in it is current at fixtureNow.
const (
	fixture = "testdata/collateral-20a06f000000-platform.json"
	fmspc   = "20a06f000000"
	rootCRL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
)

var fixtureNow = time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)

func loadFixture(t *testing.T) []Response {
	t.Helper()
	b, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var c Capture
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c.Responses
}

// fakeTransport serves responses by full URL and records what was requested.
type fakeTransport struct {
	pages map[string]Response
	asked []string
}

func (f *fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	u := r.URL.String()
	f.asked = append(f.asked, u)
	p, ok := f.pages[u]
	status := 200
	if !ok {
		status = http.StatusNotFound
	}
	h := http.Header{"Date": {"x"}}
	for k, v := range p.Headers {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: h,
		Body: io.NopCloser(strings.NewReader(string(p.Body))), Request: r}, nil
}

// serve puts the fixture's responses behind the mirror host (the root CRL stays on
// Intel's), after letting edit change them.
func serve(t *testing.T, edit func(map[string]*Response)) *fakeTransport {
	t.Helper()
	byURL := map[string]*Response{}
	for _, r := range loadFixture(t) {
		r := r
		byURL[r.URL] = &r
	}
	if edit != nil {
		edit(byURL)
	}
	ft := &fakeTransport{pages: map[string]Response{}}
	for u, r := range byURL {
		ft.pages[strings.Replace(u, "https://api.trustedservices.intel.com", "https://pccs.example", 1)] = *r
	}
	return ft
}

func capture(ft *fakeTransport, now time.Time) (*Capture, error) {
	f := &Fetcher{HTTP: &http.Client{Transport: ft}, Mirror: "https://pccs.example/"}
	return f.Capture(context.Background(), fmspc, "platform", now)
}

func TestCapture(t *testing.T) {
	ft := serve(t, nil)
	c, err := capture(ft, fixtureNow.Add(123*time.Millisecond))
	if err != nil {
		t.Fatalf("Capture: %v (asked %v)", err, ft.asked)
	}
	want := []string{TCBInfoURL(fmspc), QEIdentityURL(), PCKCRLURL("platform"), rootCRL}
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
	if c.Responses[0].Source != "https://pccs.example/tdx/certification/v4/tcb?fmspc="+fmspc {
		t.Errorf("TCB Info fetched from %s, want the mirror", c.Responses[0].Source)
	}
	if c.Responses[3].Source != rootCRL {
		t.Errorf("root CRL fetched from %s, want Intel's own host", c.Responses[3].Source)
	}
	if got := c.FileName(); got != "20261207T060000Z.json" {
		t.Errorf("FileName = %s", got)
	}
	// Bodies and issuer chains are kept byte for byte.
	orig := loadFixture(t)
	for i := range orig {
		if string(c.Responses[i].Body) != string(orig[i].Body) {
			t.Errorf("response %d body changed", i)
		}
		for k, v := range orig[i].Headers {
			if c.Responses[i].Headers[k] != v {
				t.Errorf("response %d header %s changed", i, k)
			}
		}
	}
	b, err := c.Marshal()
	if err != nil || !strings.Contains(string(b), `"body_base64"`) {
		t.Fatalf("Marshal: %v", err)
	}
}

// A capture is filed once and never replaced, so anything wrong with a response
// must be refused rather than filed.
func TestCaptureRefusesBadResponses(t *testing.T) {
	tcb, qe, pck := TCBInfoURL(fmspc), QEIdentityURL(), PCKCRLURL("platform")
	setBody := func(u, body string) func(map[string]*Response) {
		return func(m map[string]*Response) { m[u].Body = []byte(body) }
	}
	replace := func(u, old, new string) func(map[string]*Response) {
		return func(m map[string]*Response) {
			m[u].Body = []byte(strings.Replace(string(m[u].Body), old, new, 1))
		}
	}
	swap := func(a, b string) func(map[string]*Response) {
		return func(m map[string]*Response) { m[a].Body = m[b].Body }
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]*Response)
		now  time.Time
		want string
	}{
		{"error page with 200", setBody(tcb, `{"error":"service unavailable"}`), fixtureNow, "no signature"},
		{"not JSON", setBody(qe, "<html>busy</html>"), fixtureNow, "not JSON"},
		{"TCB Info for another FMSPC", replace(tcb, `"fmspc":"20a06f000000"`, `"fmspc":"90c06f000000"`), fixtureNow, "FMSPC"},
		{"SGX TCB Info", replace(tcb, `"id":"TDX"`, `"id":"SGX"`), fixtureNow, `want "TDX"`},
		{"QE Identity of another enclave", replace(qe, `"id":"TD_QE"`, `"id":"QE"`), fixtureNow, `want "TD_QE"`},
		{"PCK CRL that is not a CRL", setBody(pck, "garbage"), fixtureNow, "not a DER CRL"},
		{"PCK CRL from another issuer", swap(pck, rootCRL), fixtureNow, "Intel SGX Root CA"},
		{"root CRL that is not a CRL", setBody(rootCRL, "garbage"), fixtureNow, "root CA CRL"},
		{"no issuer chain", func(m map[string]*Response) { m[tcb].Headers = nil }, fixtureNow, "Tcb-Info-Issuer-Chain"},
		{"expired", nil, time.Date(2027, 1, 6, 6, 0, 0, 0, time.UTC), "expired"},
		{"issued in the future", nil, time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC), "in the future"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := capture(serve(t, tc.edit), tc.now)
			if err == nil {
				t.Fatalf("Capture accepted it (%d responses)", len(c.Responses))
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestCaptureFailsWhenAnItemIsMissing(t *testing.T) {
	ft := serve(t, func(m map[string]*Response) { delete(m, QEIdentityURL()) })
	if _, err := capture(ft, fixtureNow); err == nil {
		t.Fatal("Capture succeeded without QE Identity")
	}
}

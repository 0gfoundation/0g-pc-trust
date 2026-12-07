// Package collateral captures the Intel DCAP collateral a TDX quote is verified
// against, in a form a verifier can replay later (0g-pc-e2ee
// protocol/GATEWAY-EVIDENCE.md §5.2).
//
// Intel PCS serves only the current TCB Info, QE Identity and CRLs. A certificate
// may be checked months after its CVM is gone, by which time Intel may have issued
// a TCB recovery; verifying then against current collateral would judge the quote
// by rules that did not exist when it was made. So the archiver captures the
// collateral when it first files a record.
//
// A capture is a list of HTTP responses keyed by the exact URL go-tdx-guest
// requests, so a verifier serves them back to go-tdx-guest's collateral getter
// unchanged. Nothing in a capture is trusted because of who made it: every item is
// signed by Intel, and the verifier takes its evaluation time from the signed
// issue dates, not from captured_at.
//
// A capture is filed once and never replaced, so a bad one would stand forever.
// Capture therefore checks every response before returning it (see validate):
// not Intel's signatures, which the verifier checks, but enough structure that an
// error page, the wrong item, or an expired cache — most likely from a PCCS
// mirror — is refused and retried on the next run instead of filed.
package collateral

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The Intel PCS URLs go-tdx-guest requests (its pcs.TcbInfoURL, QeIdentityURL and
// PckCrlURL). They must match byte for byte: a verifier looks responses up by them.
const (
	tdxBase = "https://api.trustedservices.intel.com/tdx/certification/v4"
	sgxBase = "https://api.trustedservices.intel.com/sgx/certification/v4"
	pcsHost = "api.trustedservices.intel.com"
)

// TCBInfoURL is the TDX TCB Info URL for an FMSPC (lowercase hex).
func TCBInfoURL(fmspc string) string { return tdxBase + "/tcb?fmspc=" + fmspc }

// QEIdentityURL is the TDX QE Identity URL.
func QEIdentityURL() string { return tdxBase + "/qe/identity" }

// PCKCRLURL is the PCK CRL URL for a PCK CA ("processor" or "platform").
func PCKCRLURL(ca string) string { return sgxBase + "/pckcrl?ca=" + ca + "&encoding=der" }

// qeIdentityChainHeader is where the QE Identity response carries its issuer chain;
// the chain's root certificate names the root CA CRL, and go-tdx-guest fetches
// that CRL from there.
const qeIdentityChainHeader = "Sgx-Enclave-Identity-Issuer-Chain"

// maxBody bounds one collateral response. A PCK CRL is the largest, a few KB.
const maxBody = 1 << 20

// StatusError is a collateral request answered with a status other than 200.
type StatusError struct {
	URL    string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("GET %s: %d %s", e.URL, e.Status, http.StatusText(e.Status))
}

// ErrUnknownPlatform reports that Intel has no TCB Info for the FMSPC: no genuine
// quote names such a platform, so asking again will not help.
var ErrUnknownPlatform = errors.New("Intel has no TCB Info for this platform")

// Response is one captured HTTP response.
type Response struct {
	URL     string            `json:"url"`    // the Intel URL go-tdx-guest requests
	Source  string            `json:"source"` // where it was fetched from
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"` // only *-Issuer-Chain, names in Go canonical form
	Body    []byte            `json:"body_base64"`
}

// Capture is one complete set of collateral for a quote.
type Capture struct {
	CapturedAt time.Time  `json:"captured_at"`
	Responses  []Response `json:"responses"`
}

// Fetcher captures collateral.
type Fetcher struct {
	HTTP *http.Client
	// Mirror, when set (e.g. "https://pccs.phala.network"), replaces the scheme and
	// host of Intel PCS URLs, as a PCCS mirror serves the same paths. Responses are
	// still recorded under the Intel URL. The root CA CRL is on another Intel host
	// and is always fetched from there.
	Mirror string
}

// Capture fetches TCB Info for fmspc, QE Identity, the PCK CRL for ca, and the
// root CA CRL that QE Identity's issuer chain names.
func (f *Fetcher) Capture(ctx context.Context, fmspc, ca string, now time.Time) (*Capture, error) {
	c := &Capture{CapturedAt: now.UTC().Truncate(time.Second)}
	var qeChain string
	items := []struct {
		url   string
		check func(*Response) error
	}{
		{TCBInfoURL(fmspc), func(r *Response) error { return checkTCBInfo(r, fmspc, now) }},
		{QEIdentityURL(), func(r *Response) error { return checkQEIdentity(r, now) }},
		{PCKCRLURL(ca), func(r *Response) error { return checkPCKCRL(r, ca, now) }},
	}
	for _, it := range items {
		u := it.url
		r, err := f.get(ctx, u)
		var se *StatusError
		if u == TCBInfoURL(fmspc) && errors.As(err, &se) && se.Status == http.StatusNotFound {
			return nil, fmt.Errorf("%w: %v", ErrUnknownPlatform, err)
		}
		if err != nil {
			return nil, err
		}
		if err := it.check(r); err != nil {
			return nil, fmt.Errorf("%s (from %s): %w", u, r.Source, err)
		}
		c.Responses = append(c.Responses, *r)
		if u == QEIdentityURL() {
			qeChain = r.Headers[qeIdentityChainHeader]
		}
	}
	rootCRLs, err := rootCRLURLs(qeChain)
	if err != nil {
		return nil, fmt.Errorf("QE Identity issuer chain: %w", err)
	}
	// go-tdx-guest tries each distribution point in order and uses the first that
	// answers; record the same one.
	var errs []error
	for _, u := range rootCRLs {
		r, err := f.get(ctx, u)
		if err == nil {
			if err = checkCRL(r.Body, rootCAName, now); err != nil {
				err = fmt.Errorf("%s: %w", u, err)
			}
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		c.Responses = append(c.Responses, *r)
		return c, nil
	}
	return nil, fmt.Errorf("root CA CRL: %w", errors.Join(errs...))
}

func (f *Fetcher) get(ctx context.Context, intelURL string) (*Response, error) {
	src := intelURL
	if f.Mirror != "" && strings.HasPrefix(intelURL, "https://"+pcsHost+"/") {
		src = strings.TrimSuffix(f.Mirror, "/") + strings.TrimPrefix(intelURL, "https://"+pcsHost)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &StatusError{URL: src, Status: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", src, err)
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("GET %s: larger than %d bytes", src, maxBody)
	}
	r := &Response{URL: intelURL, Source: src, Status: resp.StatusCode, Body: body}
	for name, v := range resp.Header {
		if strings.HasSuffix(strings.ToLower(name), "-issuer-chain") && len(v) == 1 {
			if r.Headers == nil {
				r.Headers = map[string]string{}
			}
			r.Headers[http.CanonicalHeaderKey(name)] = v[0]
		}
	}
	return r, nil
}

// rootCRLURLs reads the CRL distribution points of the last certificate in a
// URL-encoded PEM issuer chain, as go-tdx-guest does for the root CA CRL.
func rootCRLURLs(header string) ([]string, error) {
	if header == "" {
		return nil, errors.New("missing")
	}
	chain, err := url.QueryUnescape(header)
	if err != nil {
		return nil, err
	}
	var root *x509.Certificate
	for rest := []byte(chain); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if root, err = x509.ParseCertificate(b.Bytes); err != nil {
			return nil, err
		}
	}
	if root == nil {
		return nil, errors.New("no certificate")
	}
	if len(root.CRLDistributionPoints) == 0 {
		return nil, errors.New("root certificate names no CRL distribution point")
	}
	return root.CRLDistributionPoints, nil
}

// Marshal encodes a capture as stored in a record.
func (c *Capture) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// FileName is the name a capture is stored under in a record's collateral/.
func (c *Capture) FileName() string {
	return c.CapturedAt.UTC().Format("20060102T150405Z") + ".json"
}

// Issuer names Intel's collateral is signed under.
const rootCAName = "Intel SGX Root CA"

var pckCANames = map[string]string{
	"processor": "Intel SGX PCK Processor CA",
	"platform":  "Intel SGX PCK Platform CA",
}

// clockSkew is how far in the future an issue date may be before it is refused:
// the archiver's clock is not Intel's.
const clockSkew = time.Hour

// signedJSON is the shape of TCB Info and QE Identity: one signed object and its
// signature.
type signedJSON struct {
	ID         string    `json:"id"`
	IssueDate  time.Time `json:"issueDate"`
	NextUpdate time.Time `json:"nextUpdate"`
	FMSPC      string    `json:"fmspc"`
}

// checkTCBInfo checks a TCB Info response: TDX TCB Info for the FMSPC asked for,
// current at now, signed, with its issuer chain.
func checkTCBInfo(r *Response, fmspc string, now time.Time) error {
	v, err := decodeSigned(r.Body, "tcbInfo", "TDX", now)
	if err != nil {
		return err
	}
	if !strings.EqualFold(v.FMSPC, fmspc) {
		return fmt.Errorf("TCB Info is for FMSPC %q, asked for %q", v.FMSPC, fmspc)
	}
	return checkIssuerChain(r, "Tcb-Info-Issuer-Chain")
}

// checkQEIdentity checks a QE Identity response: the TD QE's, current at now,
// signed, with its issuer chain.
func checkQEIdentity(r *Response, now time.Time) error {
	if _, err := decodeSigned(r.Body, "enclaveIdentity", "TD_QE", now); err != nil {
		return err
	}
	return checkIssuerChain(r, qeIdentityChainHeader)
}

// checkPCKCRL checks a PCK CRL response: a CRL issued by the PCK CA asked for,
// current at now, with its issuer chain.
func checkPCKCRL(r *Response, ca string, now time.Time) error {
	name, ok := pckCANames[ca]
	if !ok {
		return fmt.Errorf("unknown PCK CA %q", ca)
	}
	if err := checkCRL(r.Body, name, now); err != nil {
		return err
	}
	return checkIssuerChain(r, "Sgx-Pck-Crl-Issuer-Chain")
}

func decodeSigned(body []byte, member, id string, now time.Time) (*signedJSON, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	var sig string
	if err := json.Unmarshal(doc["signature"], &sig); err != nil || len(sig) == 0 {
		return nil, errors.New("no signature")
	}
	if _, err := hex.DecodeString(sig); err != nil {
		return nil, errors.New("signature is not hex")
	}
	raw, ok := doc[member]
	if !ok {
		return nil, fmt.Errorf("no %q member", member)
	}
	var v signedJSON
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("%s: %w", member, err)
	}
	if v.ID != id {
		return nil, fmt.Errorf("%s.id is %q, want %q", member, v.ID, id)
	}
	if err := current(v.IssueDate, v.NextUpdate, now); err != nil {
		return nil, fmt.Errorf("%s: %w", member, err)
	}
	return &v, nil
}

// checkCRL checks that der is a CRL issued by the named Intel CA and current at now.
func checkCRL(der []byte, issuer string, now time.Time) error {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return fmt.Errorf("not a DER CRL: %w", err)
	}
	if crl.Issuer.CommonName != issuer {
		return fmt.Errorf("CRL issued by %q, want %q", crl.Issuer.CommonName, issuer)
	}
	return current(crl.ThisUpdate, crl.NextUpdate, now)
}

// current checks that an item issued at issued and due for update at next is
// valid at now.
func current(issued, next, now time.Time) error {
	switch {
	case issued.IsZero() || next.IsZero():
		return errors.New("no issue or next-update date")
	case issued.After(now.Add(clockSkew)):
		return fmt.Errorf("issued %s, in the future", issued.Format(time.RFC3339))
	case !next.After(now):
		return fmt.Errorf("expired: next update was due %s", next.Format(time.RFC3339))
	}
	return nil
}

// checkIssuerChain checks that the response carries the named issuer chain header
// as URL-encoded PEM certificates, which the verifier needs to check the signature.
func checkIssuerChain(r *Response, header string) error {
	v := r.Headers[header]
	if v == "" {
		return fmt.Errorf("no %s header", header)
	}
	chain, err := url.QueryUnescape(v)
	if err != nil {
		return fmt.Errorf("%s: %w", header, err)
	}
	n := 0
	for rest := []byte(chain); ; n++ {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return fmt.Errorf("%s: %w", header, err)
		}
	}
	if n < 2 {
		return fmt.Errorf("%s holds %d certificates, want an intermediate and a root", header, n)
	}
	return nil
}

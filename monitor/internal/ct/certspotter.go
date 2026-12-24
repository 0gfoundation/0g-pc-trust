// Package ct lists the certificates Certificate Transparency knows for a domain
// and classifies each against the evidence archive.
//
// The source is SSLMate's Cert Spotter API, which follows the CT logs in near
// real time and answers browsers too (it sends Access-Control-Allow-Origin: *),
// so the verification website can run the same query. It covers every publicly
// trusted CA, which is the point: the certificate worth finding is the one some
// other CA issued.
package ct

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// DefaultEndpoint is the Cert Spotter issuances API.
const DefaultEndpoint = "https://api.certspotter.com/v1/issuances"

// Issuance is one certificate as Cert Spotter reports it.
type Issuance struct {
	ID           string    `json:"id"`
	TBSSHA256    string    `json:"tbs_sha256"`
	CertSHA256   string    `json:"cert_sha256"`
	PubkeySHA256 string    `json:"pubkey_sha256"`
	DNSNames     []string  `json:"dns_names"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	Revoked      bool      `json:"revoked"`
	// Revocation is when and why, for one that is Revoked. Nil otherwise, though Cert
	// Spotter sends an object of nulls (Issuances).
	Revocation *Revocation `json:"revocation,omitempty"`
	Issuer     struct {
		FriendlyName string `json:"friendly_name"`
		Name         string `json:"name"`
	} `json:"issuer"`
	// CertDER is the base64 DER of the certificate, or of its precertificate while
	// the certificate is not known (Cert Spotter's cert_der). Only when the client
	// asks for it.
	CertDER string `json:"cert_der,omitempty"`
}

// Revocation is what Cert Spotter reads off the CA's revocation data.
type Revocation struct {
	Time   string `json:"time,omitempty"` // RFC 3339
	Reason Reason `json:"reason,omitempty"`
}

// compromised: revoked because its private key was reported compromised.
func (is Issuance) compromised() bool {
	return is.Revoked && is.Revocation != nil && is.Revocation.Reason == ReasonKeyCompromise
}

// Reason is an RFC 5280 CRLReason by its name, as pcverify reports it. Cert Spotter
// sends the code, and our own reports the name: both are read.
type Reason string

var reasons = map[int]Reason{
	0: "unspecified", 1: ReasonKeyCompromise, 2: "cACompromise", 3: "affiliationChanged",
	4: "superseded", 5: ReasonRoutine, 6: "certificateHold",
	8: "removeFromCRL", 9: "privilegeWithdrawn", 10: "aACompromise",
}

func (r *Reason) UnmarshalJSON(b []byte) error {
	var code *int
	if err := json.Unmarshal(b, &code); err != nil {
		return json.Unmarshal(b, (*string)(r))
	}
	if code == nil {
		*r = ""
	} else if name, ok := reasons[*code]; ok {
		*r = name
	} else {
		*r = Reason(fmt.Sprintf("reason %d", *code))
	}
	return nil
}

// Client queries Cert Spotter.
type Client struct {
	HTTP     *http.Client
	Endpoint string // DefaultEndpoint if empty
	Token    string // optional API token; unauthenticated use is rate limited
	// CertDER also fetches each issuance's DER (Issuance.CertDER).
	CertDER bool
}

// Issuances returns every unexpired certificate valid for domain, including
// wildcard certificates that cover it, following pagination.
func (c *Client) Issuances(ctx context.Context, domain string) ([]Issuance, error) {
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	var all []Issuance
	after := ""
	for page := 0; page < 100; page++ {
		q := url.Values{}
		q.Set("domain", domain)
		q.Set("include_subdomains", "false")
		q.Set("match_wildcards", "true")
		q.Add("expand", "dns_names")
		q.Add("expand", "issuer")
		q.Add("expand", "revocation")
		if c.CertDER {
			q.Add("expand", "cert_der")
		}
		if after != "" {
			q.Set("after", after)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("cert spotter: %s (Retry-After %q): %.200s", resp.Status, resp.Header.Get("Retry-After"), body)
		}
		var batch []Issuance
		if err := json.Unmarshal(body, &batch); err != nil {
			return nil, fmt.Errorf("cert spotter: %w", err)
		}
		if len(batch) == 0 {
			return all, nil
		}
		for i := range batch {
			if !batch[i].Revoked {
				batch[i].Revocation = nil
			}
		}
		all = append(all, batch...)
		after = batch[len(batch)-1].ID
	}
	return nil, fmt.Errorf("cert spotter: more than 100 pages for %s", domain)
}

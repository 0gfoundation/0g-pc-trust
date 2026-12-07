// Package discover finds the endpoints that serve evidence bundles for a gateway
// domain deployed blue/green on Phala Cloud (0g-pc-e2ee deploy/phala).
//
// Each side publishes two public DNS records under its delegation sub-zone:
//
//	_dstack-app-address.<domain>.<label>.<zone>  TXT    "<app_id>:443"
//	<domain>.<label>.<zone>                      CNAME  _.<cluster base>
//
// and is reachable directly, whether or not it is serving traffic, at
// https://<app_id>-443s.<cluster base>/evidences/ (the same address switch.sh
// probes). Reading a standby side matters: it obtained its certificate when it
// booted, and that certificate is valid for the domain from then on.
package discover

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// Endpoint is a URL serving an evidence bundle, ending in /evidences/.
type Endpoint struct {
	Name string // for logs, e.g. "side b"
	URL  string
}

var appIDRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// ParseAppAddress parses the _dstack-app-address TXT value "<app_id>:<port>".
func ParseAppAddress(txt string) (string, error) {
	id, port, ok := strings.Cut(strings.Trim(txt, `"`), ":")
	if !ok || port != "443" || !appIDRe.MatchString(id) {
		return "", fmt.Errorf("unexpected app address %q", txt)
	}
	return id, nil
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// ParseClusterBase turns the side's CNAME target "_.<base>." into <base>, and
// accepts it only under one of the platform suffixes. The value is written by
// software the host controls, so it must not be able to point a fetch anywhere.
func ParseClusterBase(cname string, suffixes []string) (string, error) {
	b := strings.ToLower(strings.TrimSuffix(cname, "."))
	b, ok := strings.CutPrefix(b, "_.")
	if !ok || !hostRe.MatchString(b) {
		return "", fmt.Errorf("unexpected cluster alias %q", cname)
	}
	for _, s := range suffixes {
		if strings.HasSuffix(b, "."+strings.ToLower(s)) {
			return b, nil
		}
	}
	return "", fmt.Errorf("cluster %q is not under %v", b, suffixes)
}

// SideURL is the direct evidence URL of a side.
func SideURL(appID, base string) string {
	return fmt.Sprintf("https://%s-443s.%s/evidences/", appID, base)
}

// DstackSides resolves each labelled side. A side whose records are missing or
// malformed is reported in errs and skipped; the others are still returned.
func DstackSides(ctx context.Context, r *net.Resolver, domain, zone string, labels, suffixes []string) (eps []Endpoint, errs []error) {
	for _, l := range labels {
		name := domain + "." + l + "." + zone
		txts, err := r.LookupTXT(ctx, "_dstack-app-address."+name)
		if err != nil || len(txts) == 0 {
			errs = append(errs, fmt.Errorf("side %s: app address: %v", l, err))
			continue
		}
		id, err := ParseAppAddress(txts[0])
		if err != nil {
			errs = append(errs, fmt.Errorf("side %s: %w", l, err))
			continue
		}
		cname, err := r.LookupCNAME(ctx, name)
		if err != nil {
			errs = append(errs, fmt.Errorf("side %s: cluster alias: %w", l, err))
			continue
		}
		base, err := ParseClusterBase(cname, suffixes)
		if err != nil {
			errs = append(errs, fmt.Errorf("side %s: %w", l, err))
			continue
		}
		eps = append(eps, Endpoint{Name: "side " + l, URL: SideURL(id, base)})
	}
	return eps, errs
}

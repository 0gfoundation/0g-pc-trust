package main

import "testing"

func TestCheckEndpointRefusesTheDomain(t *testing.T) {
	const domain = "router-api.0g.ai"
	for _, u := range []string{
		"https://router-api.0g.ai/evidences/",
		"https://ROUTER-API.0g.ai./evidences/",
		"https://x.router-api.0g.ai/evidences/",
		"http://9a2ad9b90f028612c8c99923c47f86de6ee546d1-443s.dstack-pha1-prod5.phala.network/evidences/",
	} {
		if checkEndpoint(u, domain) == nil {
			t.Errorf("accepted %s", u)
		}
	}
	if err := checkEndpoint("https://9a2ad9b90f028612c8c99923c47f86de6ee546d1-443s.dstack-pha1-prod5.phala.network/evidences/", domain); err != nil {
		t.Errorf("refused a side address: %v", err)
	}
}

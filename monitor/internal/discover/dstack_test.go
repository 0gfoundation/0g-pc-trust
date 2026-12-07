package discover

import "testing"

func TestParseAppAddress(t *testing.T) {
	id, err := ParseAppAddress(`"9a2ad9b90f028612c8c99923c47f86de6ee546d1:443"`)
	if err != nil || id != "9a2ad9b90f028612c8c99923c47f86de6ee546d1" {
		t.Fatalf("got %q, %v", id, err)
	}
	for _, bad := range []string{
		"9a2ad9b90f028612c8c99923c47f86de6ee546d1",
		"9a2ad9b90f028612c8c99923c47f86de6ee546d1:8443",
		"evil.example.com:443",
		"9A2AD9B90F028612C8C99923C47F86DE6EE546D1:443",
	} {
		if _, err := ParseAppAddress(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseClusterBase(t *testing.T) {
	sfx := []string{"phala.network"}
	b, err := ParseClusterBase("_.dstack-pha1-prod5.phala.network.", sfx)
	if err != nil || b != "dstack-pha1-prod5.phala.network" {
		t.Fatalf("got %q, %v", b, err)
	}
	for _, bad := range []string{
		"dstack-pha1-prod5.phala.network.",
		"_._.dstack-pha1-prod5.phala.network.",
		"_.evil.example.com.",
		"_.phala.network.evil.com.",
		"_.phala.network.",
	} {
		if _, err := ParseClusterBase(bad, sfx); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if got := SideURL("9a2ad9b90f028612c8c99923c47f86de6ee546d1", b); got != "https://9a2ad9b90f028612c8c99923c47f86de6ee546d1-443s.dstack-pha1-prod5.phala.network/evidences/" {
		t.Fatal(got)
	}
}

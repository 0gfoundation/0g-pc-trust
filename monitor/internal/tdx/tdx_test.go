package tdx

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Expected values were computed independently, with go-tdx-guest (PCK chain and
// FMSPC) and 0g-pc-e2ee's evidence.ComposeHashOf (which rebuilds the version-3
// launch document), not with this package.
var sides = []struct {
	side, fmspc, ca, compose string
}{
	{"side-b", "20a06f000000", "platform", "3f1c0132576848e2a482ff609b88029adf4b48bc121924cdf10a9d166429c09d"},
	{"side-c", "90c06f000000", "platform", "777e1dadfd50e1adc6e725ad729530c69bb61155111e00926326682078e99e13"},
}

func readQuote(t *testing.T, side string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "bundle", "testdata", side, "quote.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRealQuotes(t *testing.T) {
	for _, tc := range sides {
		t.Run(tc.side, func(t *testing.T) {
			qj, err := ParseQuoteJSON(readQuote(t, tc.side))
			if err != nil {
				t.Fatal(err)
			}
			chain, err := qj.Quote.PCKChain()
			if err != nil {
				t.Fatal(err)
			}
			if len(chain) != 3 {
				t.Errorf("PCK chain has %d certificates, want 3", len(chain))
			}
			fmspc, ca, err := PCKInfo(chain[0])
			if err != nil {
				t.Fatal(err)
			}
			if fmspc != tc.fmspc || ca != tc.ca {
				t.Errorf("PCKInfo = %s, %s; want %s, %s", fmspc, ca, tc.fmspc, tc.ca)
			}
			h, err := qj.ComposeHash()
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(h[:]); got != tc.compose {
				t.Errorf("ComposeHash = %s, want %s", got, tc.compose)
			}
		})
	}
}

// editLog rewrites the event log of a quote.json with f.
func editLog(t *testing.T, b []byte, f func([]Event) []Event) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	var log []Event
	if err := json.Unmarshal([]byte(m["event_log"].(string)), &log); err != nil {
		t.Fatal(err)
	}
	enc, _ := json.Marshal(f(log))
	m["event_log"] = json.RawMessage(enc) // served as an array this time
	out, _ := json.Marshal(m)
	return out
}

func TestComposeHashRefusesALogThatDoesNotReplay(t *testing.T) {
	b := editLog(t, readQuote(t, "side-b"), func(log []Event) []Event {
		for i := range log {
			if log[i].Event == "compose-hash" {
				log[i].Payload = strings.Repeat("ab", 32)
			}
		}
		return log
	})
	qj, err := ParseQuoteJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := qj.ComposeHash(); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("ComposeHash on an edited log: %v, want a replay error", err)
	}
}

func TestComposeHashAcceptsTheLogAsAnArray(t *testing.T) {
	b := editLog(t, readQuote(t, "side-b"), func(log []Event) []Event { return log })
	qj, err := ParseQuoteJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	h, err := qj.ComposeHash()
	if err != nil || hex.EncodeToString(h[:]) != sides[0].compose {
		t.Fatalf("ComposeHash = %x, %v", h, err)
	}
}

func TestParseRefusesTruncatedQuotes(t *testing.T) {
	var q struct{ Quote string }
	json.Unmarshal(readQuote(t, "side-b"), &q)
	raw, _ := hex.DecodeString(q.Quote)
	// dstack pads quotes with zeros after the signature data, so cut inside it.
	end := 636 + int(binary.LittleEndian.Uint32(raw[632:]))
	for _, n := range []int{0, 47, 600, 640, end - 1} {
		if qq, err := Parse(raw[:n]); err == nil {
			if _, err := qq.PCKChain(); err == nil {
				t.Errorf("a quote cut to %d bytes parsed and yielded a PCK chain", n)
			}
		}
	}
}

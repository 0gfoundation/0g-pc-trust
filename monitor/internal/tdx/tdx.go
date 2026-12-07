// Package tdx reads the parts of a dstack TDX quote the archiver needs to complete
// a record: the PCK certificate (to know which Intel collateral to capture) and the
// compose hash the quote commits to (to know which app-compose.json belongs to it).
//
// Nothing here verifies anything. The quote's signature is not checked, so every
// value read from it is only what the quote claims; the archiver uses them to fetch
// and file companions, and pcverify cert (0g-pc-e2ee protocol/GATEWAY-EVIDENCE.md)
// recomputes everything from the bytes. A wrong value here can only make a record
// incomplete, never make it pass.
package tdx

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

// Quote layout (Intel TDX DCAP quote formats v4 and v5).
const (
	headerLen      = 48
	v4BodyLen      = 584
	v5BodyPrefix   = 6 // body type (2) and body size (4)
	teeTypeOffset  = 4
	teeTypeTDX     = 0x81
	mrConfigIDOff  = 184
	rtmr3Off       = 472
	registerLen    = 48
	sigLenSize     = 4
	ecdsaSigLen    = 64
	attestKeyLen   = 64
	qeReportLen    = 384
	qeReportSigLen = 64

	certDataPCKChain = 5
	certDataQEReport = 6
)

// Quote is a parsed TDX quote. Nothing in it is verified.
type Quote struct {
	Version uint16
	body    []byte // TD report body
	sigData []byte // quote signature data
}

// Parse splits a raw TDX quote into its report body and signature data.
func Parse(raw []byte) (*Quote, error) {
	if len(raw) < headerLen {
		return nil, errors.New("quote too short")
	}
	if tee := binary.LittleEndian.Uint32(raw[teeTypeOffset:]); tee != teeTypeTDX {
		return nil, fmt.Errorf("quote TEE type 0x%x, want TDX", tee)
	}
	q := &Quote{Version: binary.LittleEndian.Uint16(raw)}
	start, size := headerLen, v4BodyLen
	switch q.Version {
	case 4:
	case 5:
		if len(raw) < headerLen+v5BodyPrefix {
			return nil, errors.New("quote too short")
		}
		size = int(binary.LittleEndian.Uint32(raw[headerLen+2:]))
		start += v5BodyPrefix
		if size < v4BodyLen {
			return nil, fmt.Errorf("quote body of %d bytes is too short", size)
		}
	default:
		return nil, fmt.Errorf("unsupported quote version %d", q.Version)
	}
	rest, err := take(raw[start:], size)
	if err != nil {
		return nil, fmt.Errorf("quote body: %w", err)
	}
	q.body = raw[start : start+size]
	if len(rest) < sigLenSize {
		return nil, errors.New("quote has no signature data")
	}
	n := int(binary.LittleEndian.Uint32(rest))
	if _, err := take(rest[sigLenSize:], n); err != nil {
		return nil, fmt.Errorf("quote signature data: %w", err)
	}
	q.sigData = rest[sigLenSize : sigLenSize+n]
	return q, nil
}

// take checks that b holds at least n bytes and returns what follows them.
func take(b []byte, n int) ([]byte, error) {
	if n < 0 || len(b) < n {
		return nil, fmt.Errorf("need %d bytes, have %d", n, len(b))
	}
	return b[n:], nil
}

// MRConfigID returns the quote's MRCONFIGID register.
func (q *Quote) MRConfigID() (r [registerLen]byte) {
	copy(r[:], q.body[mrConfigIDOff:])
	return r
}

// RTMR3 returns the quote's RTMR3 register.
func (q *Quote) RTMR3() (r [registerLen]byte) {
	copy(r[:], q.body[rtmr3Off:])
	return r
}

// PCKChain returns the PCK certificate chain carried in the quote's certification
// data, leaf first.
func (q *Quote) PCKChain() ([]*x509.Certificate, error) {
	b, err := take(q.sigData, ecdsaSigLen+attestKeyLen)
	if err != nil {
		return nil, fmt.Errorf("signature data: %w", err)
	}
	typ, data, err := certData(b)
	if err != nil {
		return nil, err
	}
	if typ == certDataQEReport {
		// QE report, its signature, then the QE authentication data (2-byte
		// length), then the nested certification data.
		rest, err := take(data, qeReportLen+qeReportSigLen)
		if err != nil || len(rest) < 2 {
			return nil, errors.New("QE report certification data is truncated")
		}
		authLen := int(binary.LittleEndian.Uint16(rest))
		if rest, err = take(rest[2:], authLen); err != nil {
			return nil, fmt.Errorf("QE authentication data: %w", err)
		}
		if typ, data, err = certData(rest); err != nil {
			return nil, err
		}
	}
	if typ != certDataPCKChain {
		return nil, fmt.Errorf("certification data type %d, want a PCK certificate chain (%d)", typ, certDataPCKChain)
	}
	var chain []*x509.Certificate
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("PCK chain: %w", err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, errors.New("PCK chain holds no certificate")
	}
	return chain, nil
}

// certData reads one certification data structure: type (2), size (4), data.
func certData(b []byte) (uint16, []byte, error) {
	if len(b) < 6 {
		return 0, nil, errors.New("certification data is truncated")
	}
	typ := binary.LittleEndian.Uint16(b)
	n := int(binary.LittleEndian.Uint32(b[2:]))
	if _, err := take(b[6:], n); err != nil {
		return 0, nil, fmt.Errorf("certification data: %w", err)
	}
	return typ, b[6 : 6+n], nil
}

// PCK issuer names and the collateral "ca" parameter each one maps to.
var pckCAs = map[string]string{
	"Intel SGX PCK Processor CA": "processor",
	"Intel SGX PCK Platform CA":  "platform",
}

var (
	oidSGXExtensions = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1}
	oidFMSPC         = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 4}
)

// PCKInfo returns what Intel's collateral URLs are keyed by for this PCK
// certificate: its FMSPC (lowercase hex, as go-tdx-guest formats it) and its CA,
// "processor" or "platform".
func PCKInfo(pck *x509.Certificate) (fmspc, ca string, err error) {
	ca, ok := pckCAs[pck.Issuer.CommonName]
	if !ok {
		return "", "", fmt.Errorf("PCK certificate issued by %q, not a PCK CA", pck.Issuer.CommonName)
	}
	for _, ext := range pck.Extensions {
		if !ext.Id.Equal(oidSGXExtensions) {
			continue
		}
		var items []struct {
			ID    asn1.ObjectIdentifier
			Value asn1.RawValue
		}
		if _, err := asn1.Unmarshal(ext.Value, &items); err != nil {
			return "", "", fmt.Errorf("SGX extension: %w", err)
		}
		for _, it := range items {
			if !it.ID.Equal(oidFMSPC) {
				continue
			}
			var v []byte
			if _, err := asn1.Unmarshal(it.Value.FullBytes, &v); err != nil || len(v) != 6 {
				return "", "", errors.New("SGX extension: FMSPC is not a 6-byte octet string")
			}
			return hex.EncodeToString(v), ca, nil
		}
		return "", "", errors.New("SGX extension has no FMSPC")
	}
	return "", "", errors.New("PCK certificate has no SGX extension")
}

// Event is one entry of the event log in quote.json.
type Event struct {
	IMR       int    `json:"imr"`
	EventType uint32 `json:"event_type"`
	Event     string `json:"event"`
	Payload   string `json:"event_payload"`
}

// QuoteJSON is the dstack GetQuote reply served as quote.json.
type QuoteJSON struct {
	Quote    *Quote
	EventLog []Event
}

// ParseQuoteJSON decodes quote.json: the hex quote and, when present, the event
// log, which dstack serves either as an array or as a string holding one.
func ParseQuoteJSON(b []byte) (*QuoteJSON, error) {
	var raw struct {
		Quote    string          `json:"quote"`
		EventLog json.RawMessage `json:"event_log"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("quote.json: %w", err)
	}
	qb, err := hex.DecodeString(raw.Quote)
	if err != nil {
		return nil, fmt.Errorf("quote.json: quote is not hex: %w", err)
	}
	q, err := Parse(qb)
	if err != nil {
		return nil, err
	}
	out := &QuoteJSON{Quote: q}
	if len(raw.EventLog) > 0 && string(raw.EventLog) != "null" {
		log := []byte(raw.EventLog)
		var s string
		if json.Unmarshal(log, &s) == nil {
			log = []byte(s)
		}
		if err := json.Unmarshal(log, &out.EventLog); err != nil {
			return nil, fmt.Errorf("quote.json: event_log: %w", err)
		}
	}
	return out, nil
}

// ComposeHash returns the compose hash the quote commits to: read from MRCONFIGID
// for a version-1 layout, or from the compose-hash event of an event log that
// replays to the quote's RTMR3 for version 3. For version 3 this does not rebuild
// the launch document, so it does not establish that MRCONFIGID commits to the
// value; pcverify cert does. It is enough to tell which app-compose.json to file.
func (qj *QuoteJSON) ComposeHash() ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	mc := qj.Quote.MRConfigID()
	switch mc[0] {
	case 1:
		for _, b := range mc[1+sha256.Size:] {
			if b != 0 {
				return out, errors.New("version-1 mr_config_id has non-zero padding")
			}
		}
		copy(out[:], mc[1:])
		if out == ([sha256.Size]byte{}) {
			return out, errors.New("version-1 mr_config_id holds no compose hash")
		}
		return out, nil
	case 3:
	default:
		return out, fmt.Errorf("unsupported mr_config_id version %d", mc[0])
	}
	if len(qj.EventLog) == 0 {
		return out, errors.New("version-3 mr_config_id and no event log")
	}
	var mr [registerLen]byte
	var payload []byte
	found, ready := 0, false
	for i, e := range qj.EventLog {
		if e.IMR != 3 {
			continue
		}
		p, err := hex.DecodeString(e.Payload)
		if err != nil {
			return out, fmt.Errorf("event log entry %d: payload is not hex", i)
		}
		d := EventDigest(e.EventType, e.Event, p)
		h := sha512.New384()
		h.Write(mr[:])
		h.Write(d[:])
		copy(mr[:], h.Sum(nil))
		switch {
		case e.Event == "system-ready":
			ready = true
		case e.Event == "compose-hash" && !ready:
			payload, found = p, found+1
		}
	}
	if mr != qj.Quote.RTMR3() {
		return out, errors.New("event log does not replay to the quote's RTMR3")
	}
	if found != 1 || len(payload) != sha256.Size {
		return out, fmt.Errorf("event log has %d compose-hash events before system-ready, want one of %d bytes", found, sha256.Size)
	}
	copy(out[:], payload)
	return out, nil
}

// EventDigest is what dstack extends RTMR3 with for one event:
// SHA-384(event_type as 4 little-endian bytes ‖ ":" ‖ event ‖ ":" ‖ payload).
func EventDigest(eventType uint32, event string, payload []byte) (d [registerLen]byte) {
	h := sha512.New384()
	var ty [4]byte
	binary.LittleEndian.PutUint32(ty[:], eventType)
	h.Write(ty[:])
	h.Write([]byte(":" + event + ":"))
	h.Write(payload)
	copy(d[:], h.Sum(nil))
	return d
}

package cthistory

import (
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
)

// The extensions a certificate and its precertificate differ by (RFC 6962 §3.1, §3.3).
var (
	oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	oidPoison  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}
)

// TBSSHA256 returns the hex SHA-256 of the certificate's TBSCertificate with the
// SCT-list and precertificate-poison extensions removed: the value a certificate and
// its precertificate share, and what Cert Spotter reports as tbs_sha256. It groups
// the two records of one issuance without trusting anyone to say they belong
// together.
//
// A precertificate signed by a Precertificate Signing Certificate (RFC 6962 §3.1)
// carries that certificate's issuer and authority key identifier, which RFC 6962
// replaces when logging it. This does not, so for such a precertificate the value
// differs from its certificate's. No CA in use issues that way.
func TBSSHA256(der []byte) (string, error) {
	var cert struct {
		TBS       asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.RawValue
	}
	if rest, err := asn1.Unmarshal(der, &cert); err != nil {
		return "", fmt.Errorf("certificate: %w", err)
	} else if len(rest) != 0 {
		return "", errors.New("certificate: trailing data")
	}
	if cert.TBS.Class != asn1.ClassUniversal || cert.TBS.Tag != asn1.TagSequence || !cert.TBS.IsCompound {
		return "", errors.New("certificate: TBSCertificate is not a SEQUENCE")
	}
	var fields []byte
	sawExtensions := false
	for rest := cert.TBS.Bytes; len(rest) > 0; {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil {
			return "", fmt.Errorf("TBSCertificate: %w", err)
		}
		if f.Class != asn1.ClassContextSpecific || f.Tag != 3 {
			fields = append(fields, f.FullBytes...)
			continue
		}
		if sawExtensions || !f.IsCompound {
			return "", errors.New("TBSCertificate: malformed extensions")
		}
		sawExtensions = true
		kept, err := stripExtensions(f.Bytes)
		if err != nil {
			return "", err
		}
		if kept == nil {
			continue // no extension left: the field goes too, as X.509 allows no empty list
		}
		b, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3, IsCompound: true, Bytes: kept})
		if err != nil {
			return "", err
		}
		fields = append(fields, b...)
	}
	tbs, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: fields})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(tbs)
	return hex.EncodeToString(sum[:]), nil
}

// stripExtensions takes the contents of the [3] EXPLICIT field, a SEQUENCE OF
// Extension, and returns that SEQUENCE without the SCT-list and poison extensions,
// or nil when none is left.
func stripExtensions(explicit []byte) ([]byte, error) {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(explicit, &seq); err != nil {
		return nil, fmt.Errorf("extensions: %w", err)
	} else if len(rest) != 0 || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, errors.New("extensions: not one SEQUENCE")
	}
	var kept []byte
	n := 0
	for rest := seq.Bytes; len(rest) > 0; {
		var raw asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			return nil, fmt.Errorf("extension: %w", err)
		}
		var e pkix.Extension
		if r, err := asn1.Unmarshal(raw.FullBytes, &e); err != nil {
			return nil, fmt.Errorf("extension: %w", err)
		} else if len(r) != 0 {
			return nil, errors.New("extension: trailing data")
		}
		if e.Id.Equal(oidSCTList) || e.Id.Equal(oidPoison) {
			continue
		}
		kept = append(kept, raw.FullBytes...)
		n++
	}
	if n == 0 {
		return nil, nil
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: kept})
}

// isPrecert reports whether the certificate carries the precertificate poison.
func isPrecert(exts []pkix.Extension) bool {
	for _, e := range exts {
		if e.Id.Equal(oidPoison) {
			return true
		}
	}
	return false
}

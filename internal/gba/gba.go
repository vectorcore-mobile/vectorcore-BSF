// Derived from KimTel-Core-BSF by itskimffs (github.com/itskimffs/KimTel-Core-BSF,
// commit 2116635), used with permission; changes in ORIGIN.md.

// Package gba holds the key derivation of the Generic Bootstrapping Architecture (3GPP TS 33.220).
package gba

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

// UaHTTPDigest is the Ua security protocol identifier for HTTP Digest authentication according to TS 24.109, which the
// phones use for XCAP/Ut (TS 33.220 Annex H.3).
var UaHTTPDigest = []byte{0x01, 0x00, 0x00, 0x00, 0x02}

// UaProtocolLen is the length of a Ua security protocol identifier (TS 33.220 Annex H.1).
const UaProtocolLen = 5

// KDF is the generic key derivation function of TS 33.220 Annex B.2: HMAC-SHA-256 of key over
// S = FC || P0 || L0 || P1 || L1 || ..., where each Li is the length of Pi in two octets.
func KDF(key []byte, fc byte, params ...[]byte) []byte {
	s := []byte{fc}
	for _, p := range params {
		s = append(s, p...)
		s = append(s, byte(len(p)>>8), byte(len(p)))
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(s)
	return mac.Sum(nil)
}

// NAFID is the NAF_Id: the NAF's FQDN as the phone used it, followed by the Ua security protocol identifier.
func NAFID(fqdn string, ua []byte) []byte {
	return append([]byte(fqdn), ua...)
}

// Ks is the key material of a bootstrapping: CK || IK.
func Ks(ck, ik []byte) []byte {
	return append(append([]byte{}, ck...), ik...)
}

// KsNAF is the NAF-specific key for GBA_ME (TS 33.220 4.5.2 and B.3): KDF(Ks, "gba-me", RAND, IMPI, NAF_Id) with FC 0x01.
// The IMPI and the FQDN are ASCII, so their UTF-8 encoding after NFKC is the string itself.
func KsNAF(ks, rand []byte, impi string, nafID []byte) []byte {
	return KDF(ks, 0x01, []byte("gba-me"), rand, []byte(impi), nafID)
}

// BTID is the bootstrapping transaction identifier: base64(RAND)@BSF_servers_domain_name (TS 33.220 4.5.2).
func BTID(rand []byte, bsf string) string {
	return base64.StdEncoding.EncodeToString(rand) + "@" + bsf
}

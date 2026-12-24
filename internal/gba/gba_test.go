// Derived from KimTel-Core-BSF by itskimffs (github.com/itskimffs/KimTel-Core-BSF,
// commit 2116635), used with permission; changes in ORIGIN.md.

package gba

import (
	"encoding/hex"
	"testing"
)

// The expected Ks_NAF was computed separately in Python from the formula in TS 33.220 Annex B.
func TestKsNAF(t *testing.T) {
	ks := make([]byte, 32)
	for i := range ks {
		ks[i] = byte(i)
	}
	rand := make([]byte, 16)
	for i := range rand {
		rand[i] = byte(100 + i)
	}
	got := KsNAF(ks, rand, "242010000000001@ims.mnc001.mcc001.3gppnetwork.org", NAFID("xcap.ims.mnc001.mcc001.pub.3gppnetwork.org", UaHTTPDigest))
	if want := "789301d4ae1e96e06ce9b83dc8642782a69592dbb79fb73220418d493422e838"; hex.EncodeToString(got) != want {
		t.Errorf("Ks_NAF %x, want %s", got, want)
	}
}

func TestBTID(t *testing.T) {
	if got := BTID([]byte{0, 1, 2}, "bsf.example"); got != "AAEC@bsf.example" {
		t.Error(got)
	}
}

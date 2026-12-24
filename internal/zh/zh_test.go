// Derived from KimTel-Core-BSF by itskimffs (github.com/itskimffs/KimTel-Core-BSF,
// commit 2116635), used with permission; changes in ORIGIN.md.

package zh

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"vectorcore-bsf/internal/diameter"
	"vectorcore-bsf/internal/diameter/codec"
)

const impi = "001010000000001@ims.mnc001.mcc001.3gppnetwork.org"

// wire sends a message through its encoding.
func wire(t testing.TB, m *codec.Message) *codec.Message {
	t.Helper()
	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	out, err := codec.DecodeMessage(bytes.NewReader(b), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type maa struct {
	user, scheme string
	xres         int
	guss         string
}

// answer is an MAA as vectorcore-hss makes it (internal/diameter/zh/mar.go).
func (o maa) answer(req *codec.Message) *codec.Message {
	oct := func(code uint32, b byte, n int) *codec.AVP {
		return codec.NewOctetString(code, gpp, mandatory, bytes.Repeat([]byte{b}, n))
	}
	b := codec.NewAnswer(req).Add(codec.NewUint32(codec.CodeResultCode, 0, mandatory, codec.DiameterSuccess))
	if o.user != "" {
		b.Add(codec.NewString(codec.CodeUserName, 0, mandatory, o.user))
	}
	b.Add(diameter.Group(avpSIPAuthDataItem, gpp, mandatory,
		codec.NewUint32(613, gpp, mandatory, 1),
		codec.NewString(avpSIPAuthenticationScheme, gpp, mandatory, o.scheme),
		codec.NewOctetString(avpSIPAuthenticate, gpp, mandatory, append(bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)...)),
		oct(avpSIPAuthorization, 3, o.xres), oct(avpConfidentialityKey, 4, 16), oct(avpIntegrityKey, 5, 16)))
	if o.guss != "" {
		b.Add(codec.NewString(avpGBAUserSecSettings, gpp, mandatory, o.guss))
	}
	return b.Build()
}

func result(req *codec.Message, code uint32, experimental bool) *codec.Message {
	b := codec.NewAnswer(req)
	if experimental {
		return b.Add(diameter.Group(codec.CodeExperimentalResult, 0, mandatory,
			codec.NewUint32(codec.CodeVendorID, 0, mandatory, gpp),
			codec.NewUint32(codec.CodeExperimentalResultCode, 0, mandatory, code))).Build()
	}
	return b.Add(codec.NewUint32(codec.CodeResultCode, 0, mandatory, code)).Build()
}

func TestReadMAA(t *testing.T) {
	req := codec.NewRequest(MultimediaAuth, AppID).Build()
	for _, user := range []string{"", impi, "001010000000001"} {
		v, err := ReadMAA(wire(t, maa{user, Scheme, 8, "<guss/>"}.answer(req)), impi)
		if err != nil {
			t.Fatal(err)
		}
		if v.RAND[0] != 1 || len(v.RAND) != 16 || v.AUTN[0] != 2 || len(v.AUTN) != 16 || len(v.XRES) != 8 || v.CK[0] != 4 || v.IK[0] != 5 || string(v.GUSS) != "<guss/>" {
			t.Errorf("%+v", v)
		}
	}
	for name, a := range map[string]*codec.Message{
		"another user":    maa{"001010000000002", Scheme, 8, ""}.answer(req),
		"another scheme":  maa{impi, "Digest-AKAv1-MD5-2G-GBA", 8, ""}.answer(req),
		"short XRES":      maa{impi, Scheme, 3, ""}.answer(req),
		"no vector":       result(req, codec.DiameterSuccess, false),
		"no result":       codec.NewAnswer(req).Build(),
		"5012":            result(req, codec.DiameterUnableToComply, false),
		"a code of Cx":    result(req, 5001, true),
		"base 5401":       result(req, ErrorIdentityUnknown, false),
		"empty data item": codec.NewAnswer(req).Add(codec.NewUint32(codec.CodeResultCode, 0, mandatory, 2001), diameter.Group(avpSIPAuthDataItem, gpp, mandatory)).Build(),
	} {
		if _, err := ReadMAA(wire(t, a), impi); err == nil || errors.Is(err, ErrUserUnknown) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ReadMAA(wire(t, result(req, ErrorIdentityUnknown, true)), impi); !errors.Is(err, ErrUserUnknown) {
		t.Errorf("5401: %v", err)
	}
}

type sender func(context.Context, *codec.Message) (*codec.Message, error)

func (f sender) Request(ctx context.Context, m *codec.Message) (*codec.Message, error) {
	return f(ctx, m)
}

func TestVector(t *testing.T) {
	var got *codec.Message
	cfg := Config{OriginHost: "bsf.test", OriginRealm: "test", DestinationRealm: "hss.test", AnswerTimeout: 50 * time.Millisecond}
	c, err := New(cfg, sender(func(_ context.Context, m *codec.Message) (*codec.Message, error) {
		got = wire(t, m)
		return maa{"", Scheme, 8, ""}.answer(m), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Vector(context.Background(), impi, nil); err != nil {
		t.Fatal(err)
	}
	h := got.Header
	if h.CommandCode != 303 || h.AppID != AppID || h.Flags != codec.FlagRequest|codec.FlagProxiable {
		t.Errorf("%+v", h)
	}
	if u := got.FindAVP(codec.CodeUserName, 0); u == nil || string(u.Data) != impi {
		t.Errorf("User-Name %v", u)
	}
	if got.FindAVP(avpSIPAuthDataItem, gpp) != nil {
		t.Error("SIP-Auth-Data-Item without a synchronization failure")
	}
	if got.FindAVP(codec.CodeDestinationHost, 0) != nil {
		t.Error("Destination-Host not configured but sent")
	}

	resync := bytes.Repeat([]byte{9}, 30)
	if _, err := c.Vector(context.Background(), impi, resync); err != nil {
		t.Fatal(err)
	}
	item, err := codec.DecodeGrouped(got.FindAVP(avpSIPAuthDataItem, gpp))
	if err != nil || len(item) != 2 || string(item[0].Data) != Scheme || !bytes.Equal(item[1].Data, resync) || item[1].Code != avpSIPAuthorization {
		t.Errorf("%v %v", item, err)
	}

	// The HSS does not answer: the wait ends.
	c, _ = New(cfg, sender(func(ctx context.Context, _ *codec.Message) (*codec.Message, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}))
	if _, err := c.Vector(context.Background(), impi, nil); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("%v", err)
	}
	if _, err := New(Config{}, nil); err == nil {
		t.Error("empty settings accepted")
	}
}

// No answer from the network makes ReadMAA panic, and a vector it returns is whole.
func FuzzReadMAA(f *testing.F) {
	req := codec.NewRequest(MultimediaAuth, AppID).Build()
	for _, m := range []*codec.Message{maa{impi, Scheme, 8, "<guss/>"}.answer(req), result(req, 5401, true)} {
		b, _ := m.Encode()
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := codec.DecodeMessage(bytes.NewReader(b), 1<<16)
		if err != nil {
			return
		}
		if v, err := ReadMAA(m, impi); err == nil && (len(v.RAND) != 16 || len(v.AUTN) != 16 || len(v.CK) != 16 || len(v.IK) != 16 || len(v.XRES) < 4) {
			t.Fatalf("%+v", v)
		} else if err != nil && !strings.HasPrefix(err.Error(), "zh: ") {
			t.Fatal(err)
		}
	})
}

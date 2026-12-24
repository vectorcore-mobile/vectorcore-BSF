// Derived from KimTel-Core-BSF by itskimffs (github.com/itskimffs/KimTel-Core-BSF,
// commit 2116635), used with permission; changes in ORIGIN.md.

// Package zh is the BSF's side of Zh (TS 29.109 §4.2): the Multimedia-Auth-Request to the HSS for an authentication
// vector and the user security settings.
package zh

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"vectorcore-bsf/internal/diameter"
	"vectorcore-bsf/internal/diameter/codec"
)

// AppID is Zh (TS 29.109 §4.2 step 1).
const AppID uint32 = 16777221

// MultimediaAuth is the command code of MAR and MAA.
const MultimediaAuth uint32 = 303

// AVP codes: TS 29.229 table 6.3.1, and TS 29.109 table 6.1 for GBA-UserSecSettings.
const (
	avpGBAUserSecSettings      uint32 = 400
	avpSIPAuthenticationScheme uint32 = 608
	avpSIPAuthenticate         uint32 = 609
	avpSIPAuthorization        uint32 = 610
	avpSIPAuthDataItem         uint32 = 612
	avpConfidentialityKey      uint32 = 625
	avpIntegrityKey            uint32 = 626
)

// Scheme is the authentication scheme of HTTP Digest AKA.
const Scheme = "Digest-AKAv1-MD5"

// ErrorIdentityUnknown is DIAMETER_ERROR_IDENTITY_UNKNOWN (TS 29.109 §6.2.2.1). The codes of Cx (5001 among them) "are
// useless and therefore not required in Zh" (§6.2.2).
const ErrorIdentityUnknown uint32 = 5401

// Vector is one authentication vector from the HSS.
type Vector struct {
	RAND, AUTN, XRES, CK, IK []byte
	GUSS                     []byte // the guss document of GBA-UserSecSettings, nil when the HSS sends none
}

// Errors of Vector.
var (
	ErrUserUnknown = errors.New("zh: the HSS does not know the user")
	ErrNoAnswer    = errors.New("zh: no answer from the HSS")
)

// Sender sends a request and waits for its answer; diameter.Pool is one.
type Sender interface {
	Request(ctx context.Context, m *codec.Message) (*codec.Message, error)
}

// Config holds the settings. Every field but DestinationHost is required.
type Config struct {
	OriginHost, OriginRealm string
	DestinationRealm        string        // the HSS's realm
	DestinationHost         string        // empty lets the realm route
	AnswerTimeout           time.Duration // the longest wait for the HSS
}

// Client asks the HSS.
type Client struct {
	cfg  Config
	send Sender
}

// New creates a Client that sends through s.
func New(cfg Config, s Sender) (*Client, error) {
	if cfg.OriginHost == "" || cfg.OriginRealm == "" || cfg.DestinationRealm == "" || cfg.AnswerTimeout <= 0 {
		return nil, errors.New("zh: origin host and realm, destination realm and answer timeout are required")
	}
	return &Client{cfg: cfg, send: s}, nil
}

const (
	mandatory = codec.FlagMandatory
	gpp       = codec.Vendor3GPP
)

// Vector asks for an authentication vector for impi. resync is RAND || AUTS after the phone found the SQN out of range,
// else nil.
func (c *Client) Vector(ctx context.Context, impi string, resync []byte) (Vector, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.AnswerTimeout)
	defer cancel()
	a, err := c.send.Request(ctx, c.mar(impi, resync))
	if err != nil {
		return Vector{}, fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	return ReadMAA(a, impi)
}

func (c *Client) mar(impi string, resync []byte) *codec.Message {
	str := func(code uint32, v string) *codec.AVP { return codec.NewString(code, 0, mandatory, v) }
	b := codec.NewRequest(MultimediaAuth, AppID).Add(
		str(codec.CodeSessionID, codec.NewSessionID(c.cfg.OriginHost)),
		diameter.VendorSpecific(AppID),
		codec.NewUint32(codec.CodeAuthSessionState, 0, mandatory, codec.AuthSessionStateNoStateMaintained),
		str(codec.CodeOriginHost, c.cfg.OriginHost),
		str(codec.CodeOriginRealm, c.cfg.OriginRealm),
		str(codec.CodeDestinationRealm, c.cfg.DestinationRealm))
	if c.cfg.DestinationHost != "" {
		b.Add(str(codec.CodeDestinationHost, c.cfg.DestinationHost))
	}
	b.Add(str(codec.CodeUserName, impi))
	if resync != nil {
		// TS 29.109 §4.2 step 1: the SIP-Auth-Data-Item is there after a synchronization failure, and "should not be
		// present to indicate the authentication scheme is Digest-AKAv1-MD5" otherwise (an HSS before Rel-11 takes
		// it for a synchronization failure). TS 29.229 §6.3.11: SIP-Authorization is then RAND || AUTS.
		b.Add(diameter.Group(avpSIPAuthDataItem, gpp, mandatory,
			codec.NewString(avpSIPAuthenticationScheme, gpp, mandatory, Scheme),
			codec.NewOctetString(avpSIPAuthorization, gpp, mandatory, resync)))
	}
	return b.Build()
}

// ReadMAA reads the vector for impi out of a Multimedia-Auth-Answer.
func ReadMAA(a *codec.Message, impi string) (Vector, error) {
	switch r := diameter.ResultOf(a); {
	case r.Is(ErrorIdentityUnknown):
		return Vector{}, ErrUserUnknown
	case !r.Success():
		return Vector{}, fmt.Errorf("zh: MAA answered %s", r)
	}
	// TS 29.109 §4.2 step 3: "the User-name AVP (IMPI) may be sent back for checking". vectorcore-hss sends the IMSI
	// alone, the part before the "@" of an IMPI made from it, so that is taken too.
	if u := a.FindAVP(codec.CodeUserName, 0); u != nil {
		user, _, _ := strings.Cut(impi, "@")
		if got := string(u.Data); got != impi && got != user {
			return Vector{}, fmt.Errorf("zh: the MAA is for another user, %q", got)
		}
	}
	item := a.FindAVP(avpSIPAuthDataItem, gpp)
	if item == nil {
		return Vector{}, errors.New("zh: MAA without SIP-Auth-Data-Item")
	}
	group, err := codec.DecodeGrouped(item)
	if err != nil {
		return Vector{}, fmt.Errorf("zh: SIP-Auth-Data-Item: %w", err)
	}
	var v Vector
	var authenticate []byte
	for _, x := range group {
		if x.VendorID != gpp {
			continue
		}
		switch x.Code {
		case avpSIPAuthenticationScheme:
			// TS 29.109 §4.2 step 4: a scheme the BSF does not support ends the procedure.
			if s := string(x.Data); s != Scheme {
				return Vector{}, fmt.Errorf("zh: authentication scheme %q is not supported", s)
			}
		case avpSIPAuthenticate:
			authenticate = x.Data
		case avpSIPAuthorization:
			v.XRES = x.Data
		case avpConfidentialityKey:
			v.CK = x.Data
		case avpIntegrityKey:
			v.IK = x.Data
		}
	}
	// TS 33.102 §6.3.7: RAND, AUTN, CK and IK are 128 bits, XRES 32 to 128.
	if len(authenticate) != 32 || len(v.XRES) < 4 || len(v.XRES) > 16 || len(v.CK) != 16 || len(v.IK) != 16 {
		return Vector{}, fmt.Errorf("zh: incomplete vector: SIP-Authenticate %d, XRES %d, CK %d, IK %d octets",
			len(authenticate), len(v.XRES), len(v.CK), len(v.IK))
	}
	v.RAND, v.AUTN = authenticate[:16], authenticate[16:]
	if g := a.FindAVP(avpGBAUserSecSettings, gpp); g != nil && len(g.Data) > 0 {
		v.GUSS = g.Data
	}
	return v, nil
}

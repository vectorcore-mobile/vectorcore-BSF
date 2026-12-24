// Derived from KimTel-Core-BSF by itskimffs (github.com/itskimffs/KimTel-Core-BSF,
// commit 2116635), used with permission; changes in ORIGIN.md.

package bsf

import (
	"encoding/binary"
	"slices"
	"strings"
	"time"

	"vectorcore-bsf/internal/diameter"
	"vectorcore-bsf/internal/diameter/codec"
	"vectorcore-bsf/internal/gba"
)

// ZnAppID is Zn, and BootstrappingInfo the command code of BIR and BIA (TS 29.109 §5.2 step 1).
const (
	ZnAppID           uint32 = 16777220
	BootstrappingInfo uint32 = 310
)

// AVP codes, TS 29.109 table 6.1.
const (
	avpGBAUserSecSettings        uint32 = 400
	avpTransactionIdentifier     uint32 = 401
	avpNAFID                     uint32 = 402
	avpGAAServiceIdentifier      uint32 = 403
	avpKeyExpiryTime             uint32 = 404
	avpMEKeyMaterial             uint32 = 405
	avpBootstrapInfoCreationTime uint32 = 408
)

// Experimental results, TS 29.109 §6.2.2.
const (
	ErrorNotAuthorized                uint32 = 5402
	ErrorTransactionIdentifierInvalid uint32 = 5403
)

// NAF is an application server that gets keys.
type NAF struct {
	OriginHost string   // its Diameter identity
	Names      []string // the names phones call it by, in lower case
}

// ntpEpoch: RFC 6733 §4.3.1, a Time counts seconds since 1900-01-01.
const ntpEpoch = 2208988800

const (
	mandatory = codec.FlagMandatory
	gpp       = codec.Vendor3GPP
)

// Handle answers the requests of Zn; it is a diameter.RequestHandler. Other commands get nil (the peer then answers
// DIAMETER_UNABLE_TO_COMPLY).
func (s *Server) Handle(req *codec.Message) *codec.Message {
	if req.Header.CommandCode != BootstrappingInfo {
		return nil
	}
	set, c := s.set.Load(), &s.Counters
	from := text(req, codec.CodeOriginHost, 0)
	btid, nafID := req.FindAVP(avpTransactionIdentifier, gpp), req.FindAVP(avpNAFID, gpp)
	if from == "" || btid == nil || nafID == nil || len(nafID.Data) <= gba.UaProtocolLen {
		// TS 29.109 §5.2 step 2: other errors are DIAMETER_UNABLE_TO_COMPLY.
		c.ZnBadRequest.Add(1)
		s.log.Info("zn: request without a B-TID or a NAF-Id", "from", from)
		return s.answer(req, codec.NewUint32(codec.CodeResultCode, 0, mandatory, codec.DiameterUnableToComply)).Build()
	}
	// TS 33.220 §4.5.2: NAF_Id is the NAF's FQDN and the Ua security protocol identifier (five octets, Annex H).
	name := string(nafID.Data[:len(nafID.Data)-gba.UaProtocolLen])
	// TS 29.109 §5.2 step 2: "The BSF shall check if this NAF-Id is allowed to be used for the NAF", which its
	// Origin-Host names; if not, 5402.
	if !authorized(set.NAFs, from, name) {
		c.NAFRefused.Add(1)
		s.log.Warn("zn: this server may not have keys for this name (zn.nafs)", "from", from, "naf", name)
		return s.answer(req, experimental(ErrorNotAuthorized)).Build()
	}
	e, ok := s.store.Lookup(string(btid.Data), s.now())
	if !ok {
		c.BTIDUnknown.Add(1)
		s.log.Info("zn: unknown or expired B-TID", "from", from, "naf", name, "btid", string(btid.Data))
		return s.answer(req, experimental(ErrorTransactionIdentifierInvalid)).Build()
	}
	b := s.answer(req, codec.NewUint32(codec.CodeResultCode, 0, mandatory, codec.DiameterSuccess))
	if set.SendIMPI {
		// TS 29.109 §5.2 step 3: "may or may not send the User-name AVP (IMPI) according its configuration".
		b.Add(codec.NewString(codec.CodeUserName, 0, mandatory, e.IMPI))
	}
	b.Add(codec.NewOctetString(avpMEKeyMaterial, gpp, mandatory, gba.KsNAF(e.Ks, e.RAND, e.IMPI, nafID.Data)),
		timeAVP(avpKeyExpiryTime, e.Expires), timeAVP(avpBootstrapInfoCreationTime, e.Created))
	var services []string
	for _, a := range req.FindAVPs(avpGAAServiceIdentifier, gpp) {
		services = append(services, string(a.Data))
	}
	// OPEN: TS 29.109 §5.2 step 2 lets the BSF refuse (5402) a service the user has no settings for, or that a NAF may
	// not ask for, when so configured. No setting for it yet: the NAF gets the key without settings.
	list := e.GUSS.Select(services)
	if list != nil {
		b.Add(codec.NewOctetString(avpGBAUserSecSettings, gpp, mandatory, list))
	}
	// GBA-Type is sent only for other types than 3G GBA (TS 29.109 §5.2 step 3).
	c.KeysGiven.Add(1)
	s.log.Info("zn: key given", "from", from, "naf", name, "impi", e.IMPI, "services", strings.Join(services, " "), "user_security_settings", list != nil)
	return b.Build()
}

func authorized(nafs []NAF, originHost, name string) bool {
	return slices.ContainsFunc(nafs, func(n NAF) bool {
		return strings.EqualFold(n.OriginHost, originHost) &&
			slices.ContainsFunc(n.Names, func(x string) bool { return strings.EqualFold(x, name) })
	})
}

// answer starts a BIA (TS 29.109 §5.2 step 3) with its result.
func (s *Server) answer(req *codec.Message, result *codec.AVP) *codec.Builder {
	b := codec.NewAnswer(req)
	if sid := req.FindAVP(codec.CodeSessionID, 0); sid != nil {
		b.Add(sid)
	}
	b.Add(diameter.VendorSpecific(ZnAppID), result,
		codec.NewUint32(codec.CodeAuthSessionState, 0, mandatory, codec.AuthSessionStateNoStateMaintained),
		codec.NewString(codec.CodeOriginHost, 0, mandatory, s.originHost),
		codec.NewString(codec.CodeOriginRealm, 0, mandatory, s.originRealm))
	// RFC 6733 §6.2 — Proxy-Info is returned in the same order.
	return b.Add(req.FindAVPs(codec.CodeProxyInfo, 0)...)
}

func experimental(code uint32) *codec.AVP {
	return diameter.Group(codec.CodeExperimentalResult, 0, mandatory,
		codec.NewUint32(codec.CodeVendorID, 0, mandatory, gpp),
		codec.NewUint32(codec.CodeExperimentalResultCode, 0, mandatory, code))
}

func timeAVP(code uint32, t time.Time) *codec.AVP {
	return codec.NewOctetString(code, gpp, mandatory, binary.BigEndian.AppendUint32(nil, uint32(t.Unix()+ntpEpoch)))
}

func text(m *codec.Message, code, vendor uint32) string {
	if a := m.FindAVP(code, vendor); a != nil {
		return string(a.Data)
	}
	return ""
}

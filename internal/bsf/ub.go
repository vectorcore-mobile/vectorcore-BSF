// Derived from KimTel-Core-BSF by itskimffs (github.com/itskimffs/KimTel-Core-BSF,
// commit 2116635), used with permission; changes in ORIGIN.md.

package bsf

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"vectorcore-bsf/internal/digest"
	"vectorcore-bsf/internal/gba"
	"vectorcore-bsf/internal/guss"
	"vectorcore-bsf/internal/zh"
)

// Settings are the settings that may change while the BSF runs.
type Settings struct {
	// Names are the BSF's DNS names (TS 23.003 §16.2), in lower case. A phone that comes by one of them gets it as the
	// realm and as the domain of its B-TID; one that comes by another name gets the first.
	Names []string
	// Allowed are the address ranges phones may come from; others get 403.
	Allowed []netip.Prefix
	MaxBody int64 // largest request body taken, in octets
	// ChallengeLifetime is how long a phone has to answer a 401.
	ChallengeLifetime time.Duration
	// KeyLifetime is the key lifetime for users without one in their GUSS.
	KeyLifetime time.Duration
	Limits      Limits
	// NAFs are the application servers that get keys (Zn).
	NAFs []NAF
	// SendIMPI puts the IMPI in the answer to a NAF.
	SendIMPI bool
}

// Counters are totals since start.
type Counters struct {
	Challenges   atomic.Uint64 // 401 sent, the ones after a synchronization failure not counted
	Resyncs      atomic.Uint64 // 401 sent after a synchronization failure
	Bootstrapped atomic.Uint64 // 200
	BadRequest   atomic.Uint64
	BadResponse  atomic.Uint64 // the phone's answer is wrong
	Forbidden    atomic.Uint64 // the source address is not allowed
	Limited      atomic.Uint64 // over a limit
	UserUnknown  atomic.Uint64
	HSSFailed    atomic.Uint64

	KeysGiven      atomic.Uint64 // Zn
	NAFRefused     atomic.Uint64
	BTIDUnknown    atomic.Uint64
	ZnBadRequest   atomic.Uint64
	UnreadableGUSS atomic.Uint64
}

// Vectors gets authentication vectors from the HSS; *zh.Client is one.
type Vectors interface {
	Vector(ctx context.Context, impi string, resync []byte) (zh.Vector, error)
}

// Server is the BSF. ServeHTTP is Ub: TS 24.109 §4 and Annex A, HTTP Digest AKAv1-MD5 between the phone and the BSF.
// BIR is Zn.
type Server struct {
	Counters Counters

	originHost, originRealm string
	vectors                 Vectors
	store                   *Store
	limits                  *limiter
	log                     *slog.Logger
	now                     func() time.Time
	set                     atomic.Pointer[Settings]
}

// New creates the BSF. originHost and originRealm are its Diameter identity.
func New(originHost, originRealm string, s Settings, v Vectors, log *slog.Logger) *Server {
	x := &Server{originHost: originHost, originRealm: originRealm, vectors: v, store: NewStore(), limits: newLimiter(), log: log, now: time.Now}
	x.Apply(s)
	return x
}

// Apply puts new settings in use.
func (s *Server) Apply(set Settings) { s.set.Store(&set) }

// Sessions counts the bootstrapped phones and the open challenges.
func (s *Server) Sessions() (sessions, challenges int) { return s.store.Len() }

// Clean forgets what has expired; call it from time to time.
func (s *Server) Clean() {
	now := s.now()
	s.store.Clean(now)
	s.limits.clean(s.set.Load().Limits, now)
}

// refuse answers with an error; the reason goes to the log.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, c *atomic.Uint64, status int, why string, args ...any) {
	c.Add(1)
	s.log.InfoContext(r.Context(), "ub: refused", append([]any{"from", r.RemoteAddr, "status", status, "why", why}, args...)...)
	w.WriteHeader(status)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	set, c := s.set.Load(), &s.Counters
	// Without "3gpp-gba-tmpi", which would tell the phone that temporary identities are supported (TS 24.109 §4.2).
	w.Header().Set("Server", "VectorCore-BSF")
	from, ok := allowed(r.RemoteAddr, set.Allowed)
	if !ok {
		s.refuse(w, r, &c.Forbidden, http.StatusForbidden, "source address not in ub.allowed_sources")
		return
	}
	// TS 24.109 §A.3: the phone uses GET.
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		s.refuse(w, r, &c.BadRequest, http.StatusMethodNotAllowed, "method "+r.Method)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, set.MaxBody))
	if err != nil {
		s.refuse(w, r, &c.BadRequest, http.StatusBadRequest, "body: "+err.Error())
		return
	}
	// TS 24.109 §4.2 a): the first request already has the header, with the phone's identity.
	if n := len(r.Header.Values("Authorization")); n != 1 {
		s.refuse(w, r, &c.BadRequest, http.StatusBadRequest, fmt.Sprintf("%d Authorization headers", n))
		return
	}
	p, err := digest.Parse(r.Header.Get("Authorization"))
	if err != nil {
		s.refuse(w, r, &c.BadRequest, http.StatusBadRequest, "Authorization: "+err.Error())
		return
	}
	impi := p["username"]
	if !validIMPI(impi) {
		s.refuse(w, r, &c.BadRequest, http.StatusBadRequest, "the username is not a private identity")
		return
	}
	if strings.HasSuffix(strings.ToLower(impi), tmpiDomain) {
		// TS 33.220 §4.5.2 step 2: for a TMPI it does not know, the BSF "returns an appropriate error message to the UE.
		// The UE then deletes the TMPI and retries the request using the IMPI". This BSF gives none, so it knows none.
		s.refuse(w, r, &c.BadRequest, http.StatusForbidden, "temporary identity", "impi", impi)
		return
	}
	now := s.now()
	ch, found := s.store.take(p["nonce"], now)
	if !found {
		// The first request (empty nonce), or an answer to a challenge that is gone: challenge (again).
		s.challenge(w, r, impi, realm(r.Host, set.Names), nil, from, set)
		return
	}
	if ch.impi != impi {
		s.refuse(w, r, &c.BadRequest, http.StatusForbidden, "the challenge was for another identity", "impi", impi)
		return
	}
	if why := check(p, r, ch.realm); why != "" {
		s.refuse(w, r, &c.BadResponse, http.StatusForbidden, why, "impi", impi)
		return
	}
	if v, there := p["auts"]; there {
		// TS 24.109 §4.5, §A.4: the phone found the SQN out of range. RFC 3310 §3.4: its response is made with an empty
		// password.
		auts, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(auts) != 14 || !equal(p["response"], digest.Response(p, nil, r.Method, body)) {
			s.refuse(w, r, &c.BadResponse, http.StatusForbidden, "wrong synchronization failure answer", "impi", impi)
			return
		}
		s.challenge(w, r, impi, ch.realm, append(append([]byte{}, ch.vector.RAND...), auts...), from, set)
		return
	}
	if !equal(p["response"], digest.Response(p, ch.vector.XRES, r.Method, body)) {
		// TS 24.109 §4.3: failure is shown after N wrong answers, "N is defined by local policy"; here 1.
		s.refuse(w, r, &c.BadResponse, http.StatusForbidden, "wrong response", "impi", impi)
		return
	}
	s.bootstrapped(w, r, p, ch, now, set)
}

// bootstrapped makes the session and sends the 200 (TS 24.109 §A.3 steps 7 and 8).
func (s *Server) bootstrapped(w http.ResponseWriter, r *http.Request, p map[string]string, ch challenge, now time.Time, set *Settings) {
	v := ch.vector
	// Whole seconds: the lifetimes told to the phone (Ub) and to the NAF (Zn) "shall be identical" (TS 33.220 §4.4.6),
	// and both carry seconds.
	now = now.Truncate(time.Second)
	e := Session{BTID: gba.BTID(v.RAND, ch.realm), IMPI: ch.impi, RAND: v.RAND, Ks: gba.Ks(v.CK, v.IK), Created: now, Expires: now.Add(set.KeyLifetime)}
	if v.GUSS != nil {
		if g, err := guss.Parse(v.GUSS); err != nil {
			// The key is still good; a NAF that needs the settings sees that there are none.
			s.Counters.UnreadableGUSS.Add(1)
			s.log.WarnContext(r.Context(), "ub: the user security settings from the HSS were not read", "impi", ch.impi, "err", err)
		} else {
			e.GUSS = g
			if g.Lifetime > 0 {
				// TS 29.109 §5.2 step 3: a lifeTime in bsfInfo "is used instead of the BSF default configuration value".
				e.Expires = now.Add(g.Lifetime)
			}
		}
	}
	s.store.put(e)
	// TS 24.109 Annex C. The B-TID needs no escaping: base64 and a DNS name.
	reply := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<BootstrappingInfo xmlns="uri:3gpp-gba">
  <btid>%s</btid>
  <lifetime>%s</lifetime>
  <Extension>
    <currenttime>%s</currenttime>
  </Extension>
</BootstrappingInfo>
`, e.BTID, e.Expires.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	h := w.Header()
	h.Set("Authentication-Info", "qop=auth-int, rspauth="+digest.Quote(digest.Response(p, v.XRES, "", reply))+
		", cnonce="+digest.Quote(p["cnonce"])+", nc="+p["nc"])
	h.Set("Expires", e.Expires.UTC().Format(http.TimeFormat))
	h.Set("Content-Type", "application/vnd.3gpp.bsf+xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(reply)
	s.Counters.Bootstrapped.Add(1)
	s.log.InfoContext(r.Context(), "ub: bootstrapped", "from", r.RemoteAddr, "impi", ch.impi, "btid", e.BTID, "expires", e.Expires,
		"user_security_settings", len(e.GUSS.USS), "user_agent", r.UserAgent())
}

// challenge gets a vector from the HSS and sends it in a 401 (TS 24.109 §A.3 steps 2 to 4; RFC 3310 §3.2).
func (s *Server) challenge(w http.ResponseWriter, r *http.Request, impi, realm string, resync []byte, from netip.Addr, set *Settings) {
	c := &s.Counters
	if limit := s.limits.allow(set.Limits, impi, from, s.now()); limit != "" {
		// RFC 6585 §4.
		w.Header().Set("Retry-After", "60")
		s.refuse(w, r, &c.Limited, http.StatusTooManyRequests, "over the limit per "+limit, "impi", impi)
		return
	}
	v, err := s.vectors.Vector(r.Context(), impi, resync)
	if errors.Is(err, zh.ErrUserUnknown) {
		s.refuse(w, r, &c.UserUnknown, http.StatusForbidden, "unknown in the HSS", "impi", impi)
		return
	}
	if err != nil {
		c.HSSFailed.Add(1)
		s.log.WarnContext(r.Context(), "ub: no vector from the HSS", "impi", impi, "err", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	nonce := base64.StdEncoding.EncodeToString(append(append([]byte{}, v.RAND...), v.AUTN...))
	s.store.open(nonce, challenge{impi: impi, realm: realm, vector: v, expires: s.now().Add(set.ChallengeLifetime)})
	var opaque [16]byte
	_, _ = rand.Read(opaque[:]) // never fails (crypto/rand)
	// Set directly: Header.Set would write "Www-Authenticate". Header names have no case (RFC 7230 §3.2), but the GBA
	// client of the Samsung A33 does not see the challenge then (observed by itskimffs, 2026-11-06).
	w.Header()["WWW-Authenticate"] = []string{"Digest realm=" + digest.Quote(realm) + ", nonce=" + digest.Quote(nonce) +
		`, algorithm=` + algorithm + `, qop="auth-int", opaque=` + digest.Quote(hex.EncodeToString(opaque[:]))}
	w.WriteHeader(http.StatusUnauthorized)
	if resync != nil {
		c.Resyncs.Add(1)
	} else {
		c.Challenges.Add(1)
	}
	s.log.InfoContext(r.Context(), "ub: challenge", "from", r.RemoteAddr, "impi", impi, "realm", realm, "resync", resync != nil)
}

const (
	algorithm = "AKAv1-MD5" // RFC 3310 §3.1
	// tmpiDomain ends every temporary identity (TS 33.220 Annex B.4).
	tmpiDomain = "@tmpi.bsf.3gppnetwork.org"
	// maxIMPI: RFC 4282 §2.2, a network access identifier has at most 253 octets.
	maxIMPI = 253
)

// check reports what is wrong with the parameters of an answer to a challenge, apart from the response itself; "" when
// nothing is.
func check(p map[string]string, r *http.Request, realm string) string {
	switch {
	case p["qop"] != "auth-int":
		// TS 24.109 §4.2 b): "the quality of protection ("qop") parameter shall be "auth-int"".
		return "qop is not auth-int"
	case p["realm"] != realm:
		// TS 24.109 §4.2 d): the realm of the challenge.
		return "realm differs from the challenge"
	case p["algorithm"] != "" && !strings.EqualFold(p["algorithm"], algorithm):
		return "algorithm differs from the challenge"
	case p["cnonce"] == "" || !validNC(p["nc"]):
		// RFC 7616 §3.4: both must be there with qop.
		return "cnonce or nc missing or wrong"
	case !sameURI(p["uri"], r, realm):
		return "uri differs from the request"
	}
	return ""
}

// validNC: RFC 7616 §3.4, eight hexadecimal digits. A nonce is answered once here, so the count itself says nothing.
func validNC(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 4
}

// sameURI reports whether the uri parameter names what was requested: TS 24.109 §4.2 a), "absoluteURL
// "http://<BSF address>/" or abs_path "/"".
func sameURI(uri string, r *http.Request, realm string) bool {
	if uri == r.RequestURI {
		return uri != ""
	}
	u, err := url.Parse(uri)
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.User != nil || u.Fragment != "" {
		return false
	}
	if port := u.Port(); !strings.EqualFold(u.Hostname(), realm) || (port != "" && port != "80") {
		return false
	}
	path := u.RequestURI()
	return path == r.URL.RequestURI() || path == r.RequestURI
}

// validIMPI: TS 23.003 §13.3, a private identity is an NAI, user@realm. Control characters and spaces are in none.
func validIMPI(s string) bool {
	user, realm, ok := strings.Cut(s, "@")
	if !ok || user == "" || realm == "" || len(s) > maxIMPI {
		return false
	}
	for _, c := range []byte(s) {
		if c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

// realm is the name the phone used when it is one of names, else the first: a phone may drop a challenge whose realm
// is not the name it asked for (the Samsung A33 does; observed by itskimffs, 2026-11-06).
func realm(host string, names []string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, n := range names {
		if strings.EqualFold(n, host) {
			return n
		}
	}
	return names[0]
}

func allowed(remote string, ranges []netip.Prefix) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return netip.Addr{}, false
	}
	a := ap.Addr().Unmap().WithZone("")
	for _, p := range ranges {
		if p.Contains(a) {
			return a, true
		}
	}
	return a, false
}

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

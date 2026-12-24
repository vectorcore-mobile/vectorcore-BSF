// Derived from KimTel-Core-BSF by itskimffs (github.com/itskimffs/KimTel-Core-BSF,
// commit 2116635), used with permission; changes in ORIGIN.md.

package bsf

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"vectorcore-bsf/internal/diameter"
	"vectorcore-bsf/internal/diameter/codec"
	"vectorcore-bsf/internal/digest"
	"vectorcore-bsf/internal/gba"
	"vectorcore-bsf/internal/zh"
)

const (
	fqdn    = "bsf.mnc001.mcc001.pub.3gppnetwork.org"
	alias   = "bsf.ims.mnc001.mcc001.pub.3gppnetwork.org"
	impi    = "001010000000001@ims.mnc001.mcc001.3gppnetwork.org"
	naf     = "xcap.ims.mnc001.mcc001.pub.3gppnetwork.org"
	nafHost = "tas01.ims.mnc001.mcc001.3gppnetwork.org"
	phone   = "198.18.8.16:49155"
)

// hss gives a new vector each time and remembers what it was asked.
type hss struct {
	n      byte
	resync []byte
	last   zh.Vector
	guss   string
	err    error
}

func (h *hss) Vector(_ context.Context, user string, resync []byte) (zh.Vector, error) {
	h.n++
	if h.err != nil {
		return zh.Vector{}, h.err
	}
	if user != impi {
		return zh.Vector{}, zh.ErrUserUnknown
	}
	h.resync = resync
	fill := func(size int, b byte) []byte { return bytes.Repeat([]byte{b + h.n}, size) }
	h.last = zh.Vector{RAND: fill(16, 0x10), AUTN: fill(16, 0x20), XRES: fill(8, 0x30), CK: fill(16, 0x40), IK: fill(16, 0x50)}
	if h.guss != "" {
		h.last.GUSS = []byte(h.guss)
	}
	return h.last, nil
}

type env struct {
	t   *testing.T
	hss *hss
	s   *Server
	now time.Time
	log bytes.Buffer
}

func settings() Settings {
	return Settings{Names: []string{fqdn, alias}, Allowed: []netip.Prefix{netip.MustParsePrefix("198.18.8.0/24")}, MaxBody: 1024,
		ChallengeLifetime: time.Minute, KeyLifetime: time.Hour, Limits: Limits{PerUser: 5, PerAddress: 20, Total: 100},
		NAFs: []NAF{{OriginHost: nafHost, Names: []string{naf}}}, SendIMPI: true}
}

func setup(t *testing.T) *env {
	e := &env{t: t, hss: &hss{}, now: time.Date(2026, 12, 24, 5, 0, 0, 7e8, time.UTC)}
	e.s = New("bsf.test", "test", settings(), e.hss, slog.New(slog.NewTextHandler(&e.log, nil)))
	e.s.now = func() time.Time { return e.now }
	return e
}

func (e *env) do(change func(*http.Request), authorization string) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host, r.RemoteAddr = fqdn, phone
	r.Header.Set("Authorization", authorization)
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	e.s.ServeHTTP(w, r)
	return w
}

// first is the iPhone's first request (lab capture 2026-12-24), with a test identity.
const first = `Digest nonce="",uri="/",username="` + impi + `",response="",realm="` + fqdn + `"`

func (e *env) challenge() map[string]string {
	e.t.Helper()
	return e.read(e.do(nil, first), fqdn)
}

// read checks a 401 and returns its parameters.
func (e *env) read(w *httptest.ResponseRecorder, realm string) map[string]string {
	e.t.Helper()
	l := w.Header()["WWW-Authenticate"] // the exact spelling
	if w.Code != http.StatusUnauthorized || len(l) != 1 {
		e.t.Fatalf("%d %v", w.Code, w.Header())
	}
	c, err := digest.Parse(l[0])
	if err != nil || c["realm"] != realm || c["algorithm"] != "AKAv1-MD5" || c["qop"] != "auth-int" || c["opaque"] == "" {
		e.t.Fatalf("%v %v", c, err)
	}
	if want := base64.StdEncoding.EncodeToString(append(append([]byte{}, e.hss.last.RAND...), e.hss.last.AUTN...)); c["nonce"] != want {
		e.t.Errorf("nonce %s, want base64(RAND || AUTN) %s", c["nonce"], want)
	}
	return c
}

// params is the phone's answer to challenge c.
func params(c map[string]string) map[string]string {
	return map[string]string{"username": impi, "realm": c["realm"], "nonce": c["nonce"], "uri": "/", "qop": "auth-int", "nc": "00000001",
		"cnonce": "0a4f113b", "opaque": c["opaque"], "algorithm": "AKAv1-MD5"}
}

// sign adds the response made with password and writes the header.
func sign(p map[string]string, password []byte) string {
	p = maps.Clone(p)
	p["response"] = digest.Response(p, password, http.MethodGet, nil)
	out := "Digest "
	for k, v := range p {
		out += k + "=" + digest.Quote(v) + ", "
	}
	return out
}

var btidRE = regexp.MustCompile(`<btid>(.*)</btid>`)

func (e *env) bootstrap() string {
	e.t.Helper()
	w := e.do(nil, sign(params(e.challenge()), e.hss.last.XRES))
	m := btidRE.FindStringSubmatch(w.Body.String())
	if w.Code != http.StatusOK || m == nil {
		e.t.Fatalf("%d %s", w.Code, w.Body)
	}
	return m[1]
}

func (e *env) bir(btid, from, name string, services ...string) *codec.Message {
	e.t.Helper()
	b := codec.NewRequest(BootstrappingInfo, ZnAppID).Add(codec.NewString(codec.CodeSessionID, 0, mandatory, "naf;1"),
		codec.NewString(codec.CodeOriginHost, 0, mandatory, from),
		codec.NewString(codec.CodeProxyInfo, 0, mandatory, "proxy"),
		codec.NewString(avpTransactionIdentifier, gpp, mandatory, btid),
		codec.NewOctetString(avpNAFID, gpp, mandatory, gba.NAFID(name, gba.UaHTTPDigest)))
	for _, s := range services {
		b.Add(codec.NewString(avpGAAServiceIdentifier, gpp, mandatory, s))
	}
	raw, err := e.s.Handle(b.Build()).Encode()
	if err != nil {
		e.t.Fatal(err)
	}
	a, err := codec.DecodeMessage(bytes.NewReader(raw), 1<<16)
	if err != nil {
		e.t.Fatal(err)
	}
	if text(a, codec.CodeSessionID, 0) != "naf;1" || text(a, codec.CodeOriginHost, 0) != "bsf.test" || text(a, codec.CodeProxyInfo, 0) != "proxy" || a.IsRequest() {
		e.t.Errorf("answer %+v", a)
	}
	return a
}

func when(t *testing.T, a *codec.Message, code uint32) time.Time {
	t.Helper()
	x := a.FindAVP(code, gpp)
	if x == nil || len(x.Data) != 4 {
		t.Fatalf("AVP %d: %v", code, x)
	}
	return time.Unix(int64(binary.BigEndian.Uint32(x.Data))-2208988800, 0).UTC()
}

// TS 24.109 §A.3 and TS 29.109 §5.2: the whole login and the key for the NAF.
func TestBootstrapAndKey(t *testing.T) {
	e := setup(t)
	c := e.challenge()
	v := e.hss.last
	p := params(c)
	w := e.do(nil, sign(p, v.XRES))
	body := w.Body.Bytes()
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/vnd.3gpp.bsf+xml" || w.Header().Get("Expires") != "Thu, 24 Dec 2026 06:00:00 GMT" {
		t.Fatalf("%d %v %s", w.Code, w.Header(), body)
	}
	info, err := digest.Parse("Digest " + w.Header().Get("Authentication-Info"))
	if want := digest.Response(p, v.XRES, "", body); err != nil || info["rspauth"] != want || info["qop"] != "auth-int" || info["cnonce"] != "0a4f113b" || info["nc"] != "00000001" {
		t.Errorf("Authentication-Info %v (%v), rspauth should be %s", info, err, want)
	}
	btid := btidRE.FindSubmatch(body)
	if btid == nil || string(btid[1]) != gba.BTID(v.RAND, fqdn) || !bytes.Contains(body, []byte("<lifetime>2026-12-24T06:00:00Z</lifetime>")) {
		t.Fatalf("%s", body)
	}

	a := e.bir(string(btid[1]), strings.ToUpper(nafHost), naf)
	if r := diameter.ResultOf(a); !r.Success() {
		t.Fatalf("BIA %s", r)
	}
	want := gba.KsNAF(gba.Ks(v.CK, v.IK), v.RAND, impi, gba.NAFID(naf, gba.UaHTTPDigest))
	if k := a.FindAVP(avpMEKeyMaterial, gpp); k == nil || !bytes.Equal(k.Data, want) {
		t.Errorf("ME-Key-Material %v, the phone has %x", k, want)
	}
	if u := text(a, codec.CodeUserName, 0); u != impi {
		t.Errorf("User-Name %q", u)
	}
	if x := when(t, a, avpKeyExpiryTime); x.Format(time.RFC3339) != "2026-12-24T06:00:00Z" {
		t.Errorf("Key-ExpiryTime %v is not what the phone was told", x)
	}
	if x := when(t, a, avpBootstrapInfoCreationTime); x.Format(time.RFC3339) != "2026-12-24T05:00:00Z" {
		t.Errorf("BootstrapInfoCreationTime %v", x)
	}
	if strings.Contains(e.log.String(), base64.StdEncoding.EncodeToString(want)) || strings.Contains(e.log.String(), string(v.XRES)) {
		t.Error("a key in the log")
	}

	for _, x := range []struct {
		btid, from, name string
		want             uint32
	}{
		{"AAAA@" + fqdn, nafHost, naf, ErrorTransactionIdentifierInvalid},
		{string(btid[1]), nafHost, "other.example", ErrorNotAuthorized},
		// The name is right, but another server asks.
		{string(btid[1]), "evil.example", naf, ErrorNotAuthorized},
	} {
		a := e.bir(x.btid, x.from, x.name)
		if r := diameter.ResultOf(a); !r.Is(x.want) || a.FindAVP(avpMEKeyMaterial, gpp) != nil || a.FindAVP(codec.CodeUserName, 0) != nil {
			t.Errorf("%+v: %s", x, r)
		}
	}
	e.now = e.now.Add(time.Hour)
	if r := diameter.ResultOf(e.bir(string(btid[1]), nafHost, naf)); !r.Is(ErrorTransactionIdentifierInvalid) {
		t.Errorf("expired: %s", r)
	}
	e.s.Clean()
	if s, c := e.s.Sessions(); s != 0 || c != 0 {
		t.Errorf("%d sessions, %d challenges after the end", s, c)
	}
}

func TestZnOther(t *testing.T) {
	e := setup(t)
	btid := e.bootstrap()
	set := settings()
	set.SendIMPI, set.NAFs = false, nil
	e.s.Apply(set)
	if r := diameter.ResultOf(e.bir(btid, nafHost, naf)); !r.Is(ErrorNotAuthorized) {
		t.Errorf("no NAFs configured: %s", r)
	}
	set.NAFs = settings().NAFs
	e.s.Apply(set)
	if a := e.bir(btid, nafHost, naf); !diameter.ResultOf(a).Success() || a.FindAVP(codec.CodeUserName, 0) != nil {
		t.Error("the IMPI was sent")
	}
	for name, m := range map[string]*codec.Message{
		"nothing":      codec.NewRequest(BootstrappingInfo, ZnAppID).Build(),
		"short NAF-Id": codec.NewRequest(BootstrappingInfo, ZnAppID).Add(codec.NewString(codec.CodeOriginHost, 0, mandatory, nafHost), codec.NewString(avpTransactionIdentifier, gpp, mandatory, btid), codec.NewOctetString(avpNAFID, gpp, mandatory, gba.UaHTTPDigest)).Build(),
	} {
		if r := diameter.ResultOf(e.s.Handle(m)); r.Code != codec.DiameterUnableToComply || r.Experimental {
			t.Errorf("%s: %s", name, r)
		}
	}
	if e.s.Handle(codec.NewRequest(999, ZnAppID).Build()) != nil {
		t.Error("another command answered")
	}
}

// Every way an answer to a challenge can be wrong: 403, no session, and the nonce is used up.
func TestWrongAnswers(t *testing.T) {
	for name, change := range map[string]func(p map[string]string){
		"none (password)":   nil,
		"no qop":            func(p map[string]string) { delete(p, "qop") },
		"qop auth":          func(p map[string]string) { p["qop"] = "auth" },
		"another realm":     func(p map[string]string) { p["realm"] = alias },
		"another algorithm": func(p map[string]string) { p["algorithm"] = "MD5" },
		"no cnonce":         func(p map[string]string) { delete(p, "cnonce") },
		"no nc":             func(p map[string]string) { delete(p, "nc") },
		"nc not hex":        func(p map[string]string) { p["nc"] = "0000000x" },
		"no uri":            func(p map[string]string) { delete(p, "uri") },
		"another path":      func(p map[string]string) { p["uri"] = "/other" },
		"another host":      func(p map[string]string) { p["uri"] = "http://other.example/" },
		"another port":      func(p map[string]string) { p["uri"] = "http://" + fqdn + ":8080/" },
		"another user":      func(p map[string]string) { p["username"] = "2@x" },
		"bad auts":          func(p map[string]string) { p["auts"] = "AAAA" },
		"auts, right RES":   func(p map[string]string) { p["auts"] = base64.StdEncoding.EncodeToString(make([]byte, 14)) },
	} {
		e := setup(t)
		p := params(e.challenge())
		password := e.hss.last.XRES
		if change == nil {
			password = []byte("wrong")
		} else {
			change(p)
		}
		w := e.do(nil, sign(p, password))
		if sessions, open := e.s.Sessions(); w.Code != http.StatusForbidden || sessions != 0 || open != 0 || w.Header()["WWW-Authenticate"] != nil {
			t.Errorf("%s: %d, %d sessions, %d open", name, w.Code, sessions, open)
		}
		if e.hss.n != 1 {
			t.Errorf("%s: the HSS was asked %d times", name, e.hss.n)
		}
	}
}

func TestRightAnswers(t *testing.T) {
	for _, uri := range []string{"/", "http://" + fqdn + "/", "http://" + strings.ToUpper(fqdn) + ":80/"} {
		e := setup(t)
		p := params(e.challenge())
		p["uri"] = uri
		delete(p, "algorithm")
		if w := e.do(nil, sign(p, e.hss.last.XRES)); w.Code != http.StatusOK {
			t.Errorf("%s: %d %s", uri, w.Code, e.log.String())
		}
	}
	// A nonce is answered once, and only while it lasts; then there is a new challenge.
	e := setup(t)
	h := sign(params(e.challenge()), e.hss.last.XRES)
	e.do(nil, h)
	e.read(e.do(nil, h), fqdn)
	h = sign(params(e.challenge()), e.hss.last.XRES)
	e.now = e.now.Add(time.Minute)
	e.read(e.do(nil, h), fqdn)
}

// TS 24.109 §A.4.
func TestResync(t *testing.T) {
	e := setup(t)
	c := e.challenge()
	want := append([]byte{}, e.hss.last.RAND...)
	auts := bytes.Repeat([]byte{0xAA}, 14)
	p := params(c)
	p["auts"] = base64.StdEncoding.EncodeToString(auts)
	c = e.read(e.do(nil, sign(p, nil)), fqdn)
	if !bytes.Equal(e.hss.resync, append(want, auts...)) {
		t.Errorf("asked the HSS with %x", e.hss.resync)
	}
	if w := e.do(nil, sign(params(c), e.hss.last.XRES)); w.Code != http.StatusOK {
		t.Errorf("%d", w.Code)
	}
	if n := &e.s.Counters; n.Challenges.Load() != 1 || n.Resyncs.Load() != 1 || n.Bootstrapped.Load() != 1 {
		t.Error("counters")
	}
}

func TestRefused(t *testing.T) {
	user := func(u string) string { return `Digest username="` + u + `", nonce="", uri="/", response=""` }
	for name, x := range map[string]struct {
		authorization string
		change        func(*http.Request)
		want          int
		hss           byte // questions
	}{
		"unknown user":     {user("nobody@x"), nil, 403, 1},
		"no Authorization": {"", func(r *http.Request) { r.Header.Del("Authorization") }, 400, 0},
		"two":              {first, func(r *http.Request) { r.Header.Add("Authorization", first) }, 400, 0},
		"Basic":            {"Basic abc", nil, 400, 0},
		"malformed":        {`Digest username="`, nil, 400, 0},
		"no user":          {`Digest nonce=""`, nil, 400, 0},
		"no realm in it":   {user("001010000000001"), nil, 400, 0},
		"space":            {user("a b@x"), nil, 400, 0},
		"too long":         {user(strings.Repeat("a", 252) + "@x"), nil, 400, 0},
		"TMPI":             {user("QUJD@tmpi.bsf.3gppnetwork.org"), nil, 403, 0},
		"POST":             {first, func(r *http.Request) { r.Method = http.MethodPost }, 405, 0},
		"body":             {first, func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(strings.Repeat("a", 2000))) }, 400, 0},
		"another network":  {first, func(r *http.Request) { r.RemoteAddr = "203.0.113.1:5" }, 403, 0},
	} {
		e := setup(t)
		if w := e.do(x.change, x.authorization); w.Code != x.want || e.hss.n != x.hss || w.Header()["WWW-Authenticate"] != nil {
			t.Errorf("%s: %d, %d questions to the HSS", name, w.Code, e.hss.n)
		}
	}
	e := setup(t)
	e.hss.err = errors.New("down")
	if w := e.do(nil, first); w.Code != http.StatusServiceUnavailable || e.s.Counters.HSSFailed.Load() != 1 {
		t.Errorf("HSS down: %d", w.Code)
	}
}

// The realm is the name the phone used, if it is one of ours.
func TestNames(t *testing.T) {
	e := setup(t)
	host := func(h string) func(*http.Request) { return func(r *http.Request) { r.Host = h } }
	c := e.read(e.do(host(strings.ToUpper(alias)+":80"), first), alias)
	w := e.do(host(alias), sign(params(c), e.hss.last.XRES))
	if want := "<btid>" + gba.BTID(e.hss.last.RAND, alias) + "</btid>"; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
		t.Errorf("%d %s, want %s", w.Code, w.Body, want)
	}
	e.read(e.do(host("bsf.example.org"), first), fqdn)
}

// The header goes out as WWW-Authenticate, letter for letter, also through net/http.
func TestChallengeHeaderCase(t *testing.T) {
	e := setup(t)
	set := settings()
	set.Allowed = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	e.s.Apply(set)
	srv := httptest.NewServer(e.s)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+fqdn+"\r\nAuthorization: "+first+"\r\nConnection: close\r\n\r\n")
	raw, _ := io.ReadAll(conn)
	if !bytes.Contains(raw, []byte("\r\nWWW-Authenticate: Digest ")) {
		t.Errorf("%s", raw)
	}
}

func TestLimits(t *testing.T) {
	e := setup(t)
	for i := range 5 {
		if w := e.do(nil, first); w.Code != http.StatusUnauthorized {
			t.Fatalf("%d: %d", i, w.Code)
		}
	}
	w := e.do(nil, first)
	if w.Code != http.StatusTooManyRequests || e.hss.n != 5 || w.Header().Get("Retry-After") == "" {
		t.Errorf("over the limit per user: %d, HSS asked %d times", w.Code, e.hss.n)
	}
	// One token comes back in 12 s.
	e.now = e.now.Add(12 * time.Second)
	if w := e.do(nil, first); w.Code != http.StatusUnauthorized {
		t.Errorf("after 12 s: %d", w.Code)
	}

	set := Limits{PerUser: 100, PerAddress: 3, Total: 5}
	l, now := newLimiter(), e.now
	ask := func(user, from string) string { return l.allow(set, user, netip.MustParseAddr(from), now) }
	for i, x := range []struct{ from, want string }{
		{"2001:db8::1", ""}, {"2001:db8::2", ""}, {"2001:db8::3", ""}, {"2001:db8::4", "address"}, {"2001:db8:0:1::1", ""}, {"192.0.2.1", ""}, {"192.0.2.2", "total"},
	} {
		if got := ask("u", x.from); got != x.want {
			t.Errorf("%d %s: %q", i, x.from, got)
		}
	}
	now = now.Add(time.Minute)
	l.clean(set, now)
	if len(l.users) != 0 || len(l.address) != 0 || ask("u", "192.0.2.2") != "" {
		t.Errorf("%d users, %d addresses kept", len(l.users), len(l.address))
	}
}

func TestGUSS(t *testing.T) {
	e := setup(t)
	e.hss.guss = `<guss xmlns="urn:3gpp:gba:GBAGUSSSchema-R9:2010-02" id="x"><bsfInfo><uiccType>GBA</uiccType><lifeTime>600</lifeTime></bsfInfo><ussList><uss id="0" type="0"><uids><uid>tel:+15550100001</uid></uids><flags></flags></uss><uss id="1" type="1"><uids><uid>sip:pki@x</uid></uids><flags></flags></uss></ussList></guss>`
	btid := e.bootstrap()
	a := e.bir(btid, nafHost, naf)
	if l := text(a, avpGBAUserSecSettings, gpp); !strings.Contains(l, "tel:+15550100001") || strings.Contains(l, "pki") {
		t.Errorf("no service asked for: %s", l)
	}
	if x := when(t, a, avpKeyExpiryTime); x.Format(time.TimeOnly) != "05:10:00" {
		t.Errorf("Key-ExpiryTime %v, want the 600 s of the GUSS", x)
	}
	if l := text(e.bir(btid, nafHost, naf, "1"), avpGBAUserSecSettings, gpp); !strings.Contains(l, "sip:pki@x") || strings.Contains(l, "tel:") {
		t.Errorf("service 1: %s", l)
	}
	if a := e.bir(btid, nafHost, naf, "4"); !diameter.ResultOf(a).Success() || a.FindAVP(avpGBAUserSecSettings, gpp) != nil {
		t.Error("service 4 has no settings")
	}
	// Settings that cannot be read cost only the settings.
	e = setup(t)
	e.hss.guss = "<nonsense"
	if a := e.bir(e.bootstrap(), nafHost, naf); !diameter.ResultOf(a).Success() || a.FindAVP(avpGBAUserSecSettings, gpp) != nil || e.s.Counters.UnreadableGUSS.Load() != 1 {
		t.Error("unreadable GUSS")
	}
}

// Nothing a phone sends opens a session without the key, or makes the server panic.
func FuzzUb(f *testing.F) {
	f.Add("/", fqdn, first)
	f.Add("/", alias+":80", `Digest username="a@b", nonce="x", uri="http://`+alias+`/", auts="AAAA"`)
	f.Fuzz(func(t *testing.T, uri, host, authorization string) {
		s := New("bsf.test", "test", settings(), &hss{}, slog.New(slog.DiscardHandler))
		for range 2 {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RequestURI, r.Host, r.RemoteAddr = uri, host, phone
			r.Header.Set("Authorization", authorization)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if n, _ := s.Sessions(); w.Code == http.StatusOK || n != 0 {
				t.Fatalf("%q %q %q", uri, host, authorization)
			}
		}
	})
}

func FuzzBIR(f *testing.F) {
	b, _ := codec.NewRequest(BootstrappingInfo, ZnAppID).Add(codec.NewString(codec.CodeOriginHost, 0, mandatory, nafHost),
		codec.NewString(avpTransactionIdentifier, gpp, mandatory, "a@b"),
		codec.NewOctetString(avpNAFID, gpp, mandatory, gba.NAFID(naf, gba.UaHTTPDigest))).Build().Encode()
	f.Add(b)
	s := New("bsf.test", "test", settings(), &hss{}, slog.New(slog.DiscardHandler))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := codec.DecodeMessage(bytes.NewReader(b), 1<<16)
		if err != nil {
			return
		}
		if a := s.Handle(m); a != nil {
			if diameter.ResultOf(a).Success() || a.FindAVP(avpMEKeyMaterial, gpp) != nil {
				t.Fatal("a key without a session")
			}
			if _, err := a.Encode(); err != nil {
				t.Fatal(err)
			}
		}
	})
}

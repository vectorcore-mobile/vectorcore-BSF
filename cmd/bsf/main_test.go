package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vectorcore-bsf/internal/diameter"
	"vectorcore-bsf/internal/diameter/codec"
	"vectorcore-bsf/internal/digest"
	"vectorcore-bsf/internal/gba"
)

const (
	impi = "001010000000001@ims.mnc001.mcc001.3gppnetwork.org"
	name = "bsf.mnc001.mcc001.pub.3gppnetwork.org"
	naf  = "xcap.ims.mnc001.mcc001.pub.3gppnetwork.org"
	gpp  = codec.Vendor3GPP
	must = codec.FlagMandatory
)

var xres, ck, ik = []byte("RES\x00\xff\x80 1"), bytes.Repeat([]byte{4}, 16), bytes.Repeat([]byte{5}, 16)

// maa answers a MAR as the HSS does.
func maa(req *codec.Message) *codec.Message {
	av := append(bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)...)
	return codec.NewAnswer(req).Add(req.FindAVP(codec.CodeSessionID, 0), codec.NewUint32(codec.CodeResultCode, 0, must, 2001),
		codec.NewString(codec.CodeOriginHost, 0, must, "hss.test"), codec.NewString(codec.CodeOriginRealm, 0, must, "test"),
		diameter.Group(612, gpp, must, codec.NewString(608, gpp, must, "Digest-AKAv1-MD5"), codec.NewOctetString(609, gpp, must, av),
			codec.NewOctetString(610, gpp, must, xres), codec.NewOctetString(625, gpp, must, ck), codec.NewOctetString(626, gpp, must, ik))).Build()
}

func get(t *testing.T, url string) string {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d %s", url, res.StatusCode, b)
	}
	return string(b)
}

// The program from its configuration file on: a phone logs in over HTTP, the vector comes through a DRA over TCP, a NAF
// gets the key through the same DRA, and the program stops when told.
func TestRun(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dra, err := diameter.NewPeer(diameter.Config{Name: "bsf", Address: "-", Transport: "tcp", LocalFQDN: "dra01.epc.example.net", LocalRealm: "epc.example.net",
		ProductName: "test", PeerFQDN: "bsf.epc.example.net", VendorID: gpp, AppIDs: []uint32{16777220, 16777221}, DialTimeout: time.Second,
		CapabilityTimeout: 5 * time.Second, DisconnectTimeout: time.Second, ReconnectInterval: time.Second, WatchdogInterval: 10 * time.Second,
		MaxMessageBytes: 65536, QueueLength: 10}, maa, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = dra.RunInbound(context.Background(), c)
		}
	}()

	b, err := os.ReadFile("../../config/bsf.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	text := string(b)
	for _, x := range [][2]string{
		{"0.0.0.0:80", "127.0.0.1:0"}, {"127.0.0.1:8086", "127.0.0.1:0"}, {"192.0.2.0/24", "127.0.0.0/8"}, {"192.0.2.35:3868", ln.Addr().String()},
		{"/var/log/vectorcore/bsf.log", filepath.Join(dir, "log", "bsf.log")},
		{`    - {name: dra02, fqdn: dra02.epc.example.net, address: "192.0.2.36:3868", transport: tcp}` + "\n", ""},
	} {
		if !strings.Contains(text, x[0]) {
			t.Fatalf("%q is not in the example", x[0])
		}
		text = strings.ReplaceAll(text, x[0], x[1])
	}
	path := filepath.Join(dir, "bsf.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	addrs, done := make(chan [2]string, 1), make(chan error, 1)
	go func() { done <- run(ctx, path, false, func(ub, api string) { addrs <- [2]string{ub, api} }) }()
	var ub, api string
	select {
	case a := <-addrs:
		ub, api = "http://"+a[0]+"/", "http://"+a[1]
	case err := <-done:
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); dra.Status().State != "OPEN"; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no Diameter connection")
		}
	}

	ask := func(authorization string) *http.Response {
		r, _ := http.NewRequest(http.MethodGet, ub, nil)
		r.Host = name
		r.Header.Set("Authorization", authorization)
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := ask(`Digest nonce="",uri="/",username="` + impi + `",response="",realm="` + name + `"`)
	res.Body.Close()
	c, err := digest.Parse(res.Header.Get("WWW-Authenticate"))
	if res.StatusCode != http.StatusUnauthorized || err != nil {
		t.Fatalf("%d %v\n%s", res.StatusCode, err, get(t, api+"/api/v1/logs"))
	}
	p := map[string]string{"username": impi, "realm": c["realm"], "nonce": c["nonce"], "uri": "/", "qop": "auth-int", "nc": "00000001", "cnonce": "abc"}
	h := "Digest response=" + digest.Quote(digest.Response(p, xres, http.MethodGet, nil))
	for k, v := range p {
		h += "," + k + "=" + digest.Quote(v)
	}
	res = ask(h)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	btid := gba.BTID(bytes.Repeat([]byte{1}, 16), name)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), btid) {
		t.Fatalf("%d %s", res.StatusCode, body)
	}

	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	id := gba.NAFID(naf, gba.UaHTTPDigest)
	a, err := dra.Request(rctx, codec.NewRequest(310, 16777220).Add(codec.NewString(codec.CodeSessionID, 0, must, "naf;1"),
		diameter.VendorSpecific(16777220), codec.NewString(codec.CodeOriginHost, 0, must, "tas01.ims.example.net"),
		codec.NewString(codec.CodeOriginRealm, 0, must, "ims.example.net"), codec.NewString(codec.CodeDestinationRealm, 0, must, "epc.example.net"),
		codec.NewString(401, gpp, must, btid), codec.NewOctetString(402, gpp, must, id)).Build())
	if err != nil {
		t.Fatal(err)
	}
	want := gba.KsNAF(gba.Ks(ck, ik), bytes.Repeat([]byte{1}, 16), impi, id)
	if k := a.FindAVP(405, gpp); k == nil || !bytes.Equal(k.Data, want) {
		t.Fatalf("%s: key %v", diameter.ResultOf(a), k)
	}

	var st struct {
		Ub struct{ Sessions, Bootstrapped int }
		Zn struct {
			Keys int `json:"keys_given"`
		}
		Diameter []struct{ State string }
	}
	if err := json.Unmarshal([]byte(get(t, api+"/api/v1/status")), &st); err != nil || st.Ub.Sessions != 1 || st.Ub.Bootstrapped != 1 || st.Zn.Keys != 1 ||
		len(st.Diameter) != 1 || st.Diameter[0].State != "OPEN" {
		t.Errorf("status %+v %v", st, err)
	}
	for _, m := range []string{`bsf_bootstrap_total{result="ok"} 1`, `bsf_zn_total{result="ok"} 1`, `bsf_diameter_peer_up{peer="dra01"} 1`, "bsf_sessions 1"} {
		if x := get(t, api+"/metrics"); !strings.Contains(x, m+"\n") {
			t.Errorf("no %s in\n%s", m, x)
		}
	}
	get(t, api+"/api/v1/health")
	get(t, api+"/api/v1/settings")
	all, _ := os.ReadFile(filepath.Join(dir, "log", "bsf.log"))
	for _, secret := range [][]byte{want, ck, ik, xres} {
		for _, form := range []string{string(secret), fmt.Sprintf("%x", secret), fmt.Sprint(secret)} {
			if strings.Contains(string(all), form) {
				t.Errorf("a key in the log: %q", form)
			}
		}
	}

	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("does not stop")
	}
}

func TestRunRefuses(t *testing.T) {
	for _, path := range []string{"", "/nonexistent.yaml"} {
		if err := run(context.Background(), path, false, nil); err == nil {
			t.Errorf("%q accepted", path)
		}
	}
}

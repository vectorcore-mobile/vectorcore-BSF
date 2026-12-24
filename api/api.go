// Package api is the management API of the BSF.
package api

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-bsf/internal/bsf"
	"vectorcore-bsf/internal/config"
	"vectorcore-bsf/internal/diameter"
	"vectorcore-bsf/internal/logs"
	"vectorcore-bsf/internal/mgmt"
)

// Health is the liveness answer.
type Health struct {
	Status string `json:"status" example:"ok"`
}

// Status is the BSF's state. Counters are totals since start.
type Status struct {
	Role      string         `json:"role" enum:"bsf"`
	Version   string         `json:"version"`
	BuildDate string         `json:"build_date"`
	StartedAt time.Time      `json:"started_at"`
	Ub        UbStatus       `json:"ub"`
	Zn        ZnStatus       `json:"zn"`
	Diameter  []DiameterPeer `json:"diameter" nullable:"false"`
}

// UbStatus is the phones' side.
type UbStatus struct {
	Listen       string `json:"listen"`
	Sessions     int    `json:"sessions" doc:"Phones logged in: their keys are held here."`
	Open         int    `json:"open_challenges" doc:"Challenges not answered yet."`
	Challenges   uint64 `json:"challenges" doc:"Challenges sent (401), those after a synchronization failure not counted."`
	Resyncs      uint64 `json:"resyncs" doc:"Challenges sent after the phone found the sequence number out of range."`
	Bootstrapped uint64 `json:"bootstrapped" doc:"Logins that succeeded."`
	BadResponse  uint64 `json:"bad_response" doc:"Wrong answers to a challenge (403)."`
	BadRequest   uint64 `json:"bad_request" doc:"Requests without a usable identity, or malformed."`
	Forbidden    uint64 `json:"forbidden" doc:"403: the source address is not in ub.allowed_sources."`
	Limited      uint64 `json:"limited" doc:"429: over ub.limits."`
	UserUnknown  uint64 `json:"user_unknown" doc:"Users the HSS does not know (403)."`
	HSSFailed    uint64 `json:"hss_failed" doc:"No vector from the HSS (503)."`
	BadSettings  uint64 `json:"unreadable_user_settings" doc:"User security settings from the HSS that could not be read; the login went on without them."`
}

// ZnStatus is the application servers' side.
type ZnStatus struct {
	KeysGiven   uint64 `json:"keys_given"`
	NAFRefused  uint64 `json:"naf_refused" doc:"Requests from a server, or for a name, not in zn.nafs (5402)."`
	BTIDUnknown uint64 `json:"btid_unknown" doc:"Requests for a login that is unknown or over (5403); the phone then logs in again."`
	BadRequest  uint64 `json:"bad_request"`
}

// DiameterPeer is one Diameter connection.
type DiameterPeer struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	State     string `json:"state"`
	Remote    string `json:"remote"`
}

// LogLine is one log record.
type LogLine struct {
	Time    time.Time  `json:"time"`
	Level   string     `json:"level" doc:"DEBUG, INFO, WARN or ERROR."`
	Message string     `json:"message"`
	Fields  []LogField `json:"fields" nullable:"false"`
}

// LogField is one detail of a log record, in the order it was logged.
type LogField struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// BSF serves the BSF's data. Its fields may be nil when only the API description is needed.
type BSF struct {
	Version, BuildDate string
	StartedAt          time.Time
	UbListen           string
	Server             *bsf.Server
	Diameter           *diameter.Pool
	Logs               *logs.Ring
	Settings           *config.Manager
}

func (p BSF) status() Status {
	s := Status{Role: "bsf", Version: p.Version, BuildDate: p.BuildDate, StartedAt: p.StartedAt, Ub: UbStatus{Listen: p.UbListen}, Diameter: []DiameterPeer{}}
	if x := p.Server; x != nil {
		c := &x.Counters
		u := &s.Ub
		u.Sessions, u.Open = x.Sessions()
		u.Challenges, u.Resyncs, u.Bootstrapped = c.Challenges.Load(), c.Resyncs.Load(), c.Bootstrapped.Load()
		u.BadResponse, u.BadRequest, u.Forbidden, u.Limited = c.BadResponse.Load(), c.BadRequest.Load(), c.Forbidden.Load(), c.Limited.Load()
		u.UserUnknown, u.HSSFailed, u.BadSettings = c.UserUnknown.Load(), c.HSSFailed.Load(), c.UnreadableGUSS.Load()
		s.Zn = ZnStatus{KeysGiven: c.KeysGiven.Load(), NAFRefused: c.NAFRefused.Load(), BTIDUnknown: c.BTIDUnknown.Load(), BadRequest: c.ZnBadRequest.Load()}
	}
	if p.Diameter != nil {
		for _, d := range p.Diameter.Status() {
			s.Diameter = append(s.Diameter, DiameterPeer{d.Name, d.Transport, d.State, d.RemoteFQDN})
		}
	}
	return s
}

// Register adds the operations.
func (p BSF) Register(a huma.API) {
	huma.Get(a, mgmt.BasePath+"/health", func(context.Context, *struct{}) (*struct{ Body Health }, error) {
		return &struct{ Body Health }{Health{"ok"}}, nil
	})
	huma.Get(a, mgmt.BasePath+"/status", func(context.Context, *struct{}) (*struct{ Body Status }, error) {
		return &struct{ Body Status }{p.status()}, nil
	})
	huma.Get(a, mgmt.BasePath+"/logs", func(context.Context, *struct{}) (*struct{ Body []LogLine }, error) {
		out := []LogLine{}
		if p.Logs != nil {
			for _, e := range p.Logs.Recent() {
				l := LogLine{Time: e.Time, Level: e.Level.String(), Message: e.Message, Fields: []LogField{}}
				for _, f := range e.Fields {
					l.Fields = append(l.Fields, LogField{f.Key, f.Value})
				}
				out = append(out, l)
			}
		}
		return &struct{ Body []LogLine }{out}, nil
	})
	registerSettings(a, p.Settings)
}

// Metrics writes the state as Prometheus text.
func (p BSF) Metrics(w io.Writer) {
	s := p.status()
	head := func(name, kind, help string) { fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind) }
	head("bsf_sessions", "gauge", "Phones logged in.")
	fmt.Fprintf(w, "bsf_sessions %d\n", s.Ub.Sessions)
	head("bsf_open_challenges", "gauge", "Challenges not answered yet.")
	fmt.Fprintf(w, "bsf_open_challenges %d\n", s.Ub.Open)
	type kv struct {
		k string
		v uint64
	}
	u := s.Ub
	head("bsf_bootstrap_total", "counter", "Requests of phones (Ub), by result.")
	for _, e := range []kv{{"challenge", u.Challenges}, {"resync", u.Resyncs}, {"ok", u.Bootstrapped}, {"bad_response", u.BadResponse},
		{"bad_request", u.BadRequest}, {"forbidden", u.Forbidden}, {"limited", u.Limited}, {"user_unknown", u.UserUnknown}, {"hss_error", u.HSSFailed}} {
		fmt.Fprintf(w, "bsf_bootstrap_total{result=%q} %d\n", e.k, e.v)
	}
	head("bsf_unreadable_user_settings_total", "counter", "User security settings from the HSS that could not be read.")
	fmt.Fprintf(w, "bsf_unreadable_user_settings_total %d\n", u.BadSettings)
	head("bsf_zn_total", "counter", "Requests of application servers (Zn), by result.")
	for _, e := range []kv{{"ok", s.Zn.KeysGiven}, {"naf_not_authorized", s.Zn.NAFRefused}, {"btid_invalid", s.Zn.BTIDUnknown}, {"bad_request", s.Zn.BadRequest}} {
		fmt.Fprintf(w, "bsf_zn_total{result=%q} %d\n", e.k, e.v)
	}
	head("bsf_diameter_peer_up", "gauge", "1 while the Diameter connection is open.")
	for _, d := range s.Diameter {
		up := 0
		if d.State == diameter.StateOpen.String() {
			up = 1
		}
		fmt.Fprintf(w, "bsf_diameter_peer_up{peer=%q} %d\n", d.Name, up)
	}
}

package bsf

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"vectorcore-bsf/internal/config"
	"vectorcore-bsf/internal/diameter"
	"vectorcore-bsf/internal/zh"
)

// productName is the Product-Name of the capabilities exchange.
const productName = "VectorCore BSF"

// Config is the configuration file.
type Config struct {
	Log             config.Log      `yaml:"log"`
	ShutdownTimeout config.Duration `yaml:"shutdown_timeout"`
	Ub              UbConfig        `yaml:"ub"`
	Zh              ZhConfig        `yaml:"zh"`
	Zn              ZnConfig        `yaml:"zn"`
	Diameter        config.Diameter `yaml:"diameter"`
	API             config.API      `yaml:"api"`
}

// UbConfig is the "ub" section: the phones' side.
type UbConfig struct {
	Listen            string          `yaml:"listen"`
	Names             []string        `yaml:"names"`
	AllowedSources    []string        `yaml:"allowed_sources"`
	KeyLifetime       config.Duration `yaml:"key_lifetime"`
	ChallengeLifetime config.Duration `yaml:"challenge_lifetime"`
	Limits            struct {
		PerUser    int `yaml:"per_user"`
		PerAddress int `yaml:"per_address"`
		Total      int `yaml:"total"`
	} `yaml:"limits"`
	MaxBodyBytes int64           `yaml:"max_body_bytes"`
	ReadTimeout  config.Duration `yaml:"read_timeout"`
	IdleTimeout  config.Duration `yaml:"idle_timeout"`
}

// ZhConfig is the "zh" section: the HSS's side.
type ZhConfig struct {
	DestinationHost string          `yaml:"destination_host"`
	AnswerTimeout   config.Duration `yaml:"answer_timeout"`
}

// ZnConfig is the "zn" section: the application servers' side.
type ZnConfig struct {
	SendIMPI *bool       `yaml:"send_impi"`
	NAFs     []NAFConfig `yaml:"nafs"`
}

// NAFConfig is one application server.
type NAFConfig struct {
	OriginHost string   `yaml:"origin_host"`
	Names      []string `yaml:"names"`
}

// RestartPaths are the settings put in use only at start; the rest apply when the file is saved or re-read.
var RestartPaths = append(slices.Clone(config.CommonRestart), "zh", "ub.listen", "ub.read_timeout", "ub.idle_timeout")

// Validate reports every problem at once.
func (c *Config) Validate() error {
	errs := []error{c.Log.Validate(), c.API.Validate()}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("shutdown_timeout must be positive"))
	}
	if _, err := netip.ParseAddrPort(c.Ub.Listen); err != nil {
		errs = append(errs, fmt.Errorf("ub.listen: %w", err))
	}
	if c.Ub.ReadTimeout <= 0 || c.Ub.IdleTimeout <= 0 {
		errs = append(errs, errors.New("ub.read_timeout and ub.idle_timeout must be positive"))
	}
	if _, err := c.Settings(); err != nil {
		errs = append(errs, err)
	}
	pool, err := c.NewPool(nil, slog.New(slog.DiscardHandler))
	if err != nil {
		errs = append(errs, fmt.Errorf("diameter: %w", err))
	} else if _, err := c.NewZh(pool); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Settings returns the checked settings that may change while the BSF runs.
func (c *Config) Settings() (Settings, error) {
	u := c.Ub
	var errs []error
	bad := func(cond bool, msg string) {
		if cond {
			errs = append(errs, errors.New(msg))
		}
	}
	names := func(path string, l []string) (out []string) {
		bad(len(l) == 0, path+" must not be empty")
		for i, n := range l {
			n = strings.ToLower(n)
			bad(!dnsName(n), fmt.Sprintf("%s[%d]: %q is not a DNS name", path, i, n))
			out = append(out, n)
		}
		return out
	}
	s := Settings{MaxBody: u.MaxBodyBytes, ChallengeLifetime: time.Duration(u.ChallengeLifetime), KeyLifetime: time.Duration(u.KeyLifetime),
		Limits: Limits{PerUser: u.Limits.PerUser, PerAddress: u.Limits.PerAddress, Total: u.Limits.Total}}
	s.Names = names("ub.names", u.Names)
	for i, v := range u.AllowedSources {
		p, err := config.ParsePrefix(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("ub.allowed_sources[%d]: %w", i, err))
			continue
		}
		s.Allowed = append(s.Allowed, p)
	}
	bad(len(u.AllowedSources) == 0, "ub.allowed_sources must list the phones' address ranges")
	bad(u.KeyLifetime < config.Duration(time.Second), "ub.key_lifetime must be at least 1s")
	bad(u.ChallengeLifetime <= 0, "ub.challenge_lifetime must be positive")
	bad(u.MaxBodyBytes <= 0, "ub.max_body_bytes must be positive")
	bad(s.Limits.PerUser <= 0 || s.Limits.PerAddress <= 0 || s.Limits.Total <= 0, "ub.limits: per_user, per_address and total must be positive")
	bad(c.Zn.SendIMPI == nil, "zn.send_impi must be true or false")
	s.SendIMPI = c.Zn.SendIMPI != nil && *c.Zn.SendIMPI
	for i, n := range c.Zn.NAFs {
		path := fmt.Sprintf("zn.nafs[%d]", i)
		bad(!dnsName(strings.ToLower(n.OriginHost)), path+".origin_host must be the server's Diameter identity, a DNS name")
		s.NAFs = append(s.NAFs, NAF{OriginHost: n.OriginHost, Names: names(path+".names", n.Names)})
	}
	return s, errors.Join(errs...)
}

// NewPool creates the Diameter connections; handle answers the requests that come over them. Start it to connect.
func (c *Config) NewPool(handle diameter.RequestHandler, log *slog.Logger) (*diameter.Pool, error) {
	return c.Diameter.NewPool(productName, []uint32{zh.AppID, ZnAppID}, nil,
		diameter.ByApplication(map[uint32]diameter.RequestHandler{ZnAppID: handle}), log)
}

// NewZh creates the client for the HSS.
func (c *Config) NewZh(s zh.Sender) (*zh.Client, error) {
	return zh.New(zh.Config{OriginHost: c.Diameter.LocalFQDN, OriginRealm: c.Diameter.LocalRealm, DestinationRealm: c.Diameter.DestinationRealm,
		DestinationHost: c.Zh.DestinationHost, AnswerTimeout: time.Duration(c.Zh.AnswerTimeout)}, s)
}

// dnsName: TS 23.003 §16.2, labels of letters, digits and hyphens that begin and end with a letter or digit
// (RFC 1035 §2.3.1 and RFC 1123 §2.1; at most 63 octets each, 253 in all).
func dnsName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for l := range strings.SplitSeq(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range []byte(l) {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

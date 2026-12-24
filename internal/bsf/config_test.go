package bsf

import (
	"os"
	"strings"
	"testing"

	"vectorcore-bsf/internal/config"
	"vectorcore-bsf/internal/config/configtest"
)

const example = "../../config/bsf.example.yaml"

func newFile() config.File { return &Config{} }

func TestExampleConfig(t *testing.T) {
	configtest.Check(t, example, newFile, RestartPaths, "ub.key_lifetime", "12h", func(f config.File) bool {
		s, err := f.(*Config).Settings()
		return err == nil && s.KeyLifetime.Hours() == 12 && len(s.Names) == 2 && len(s.NAFs) == 1 && s.SendIMPI
	})
	configtest.CheckEnums(t, example, newFile)
}

func TestConfigRefuses(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range [][3]string{
		{"listen: 0.0.0.0:80 ", "listen: 80 ", "ub.listen"},
		{"- bsf.mnc001", "- bsf_x.mnc001", "ub.names[0]"},
		{"allowed_sources: [192.0.2.0/24]", "allowed_sources: []", "ub.allowed_sources"},
		{"allowed_sources: [192.0.2.0/24]", "allowed_sources: [192.0.2.1/24]", "ub.allowed_sources[0]"},
		{"key_lifetime: 24h", "key_lifetime: 0s", "ub.key_lifetime"},
		{"per_user: 6", "per_user: 0", "ub.limits"},
		{"send_impi: true", "send_impi:", "zn.send_impi"},
		{"origin_host: tas01.ims.example.net", `origin_host: ""`, "zn.nafs[0].origin_host"},
		{"names: [xcap.ims.mnc001.mcc001.pub.3gppnetwork.org]", "names: []", "zn.nafs[0].names"},
		{"answer_timeout: 5s", "answer_timeout: 0s", "zh: "},
		{"transport: tcp}  #", "transport: udp}  #", "diameter: "},
		{"watchdog_interval: 10s", "watchdog_interval: 1s", "watchdog"},
	} {
		s := strings.Replace(string(b), x[0], x[1], 1)
		if s == string(b) {
			t.Fatalf("%q is not in the example", x[0])
		}
		if err := config.Parse([]byte(s), &Config{}); err == nil || !strings.Contains(err.Error(), x[2]) {
			t.Errorf("%s: %v", x[1], err)
		}
	}
	// No NAF is allowed: the login of the phones can be tried without one.
	s := string(b)
	i, j := strings.Index(s, "  nafs:"), strings.Index(s, "\n# The connections")
	if err := config.Parse([]byte(s[:i]+s[j:]), &Config{}); err != nil {
		t.Error(err)
	}
}

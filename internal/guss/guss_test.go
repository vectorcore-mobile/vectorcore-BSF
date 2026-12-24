// Derived from KimTel-Core-BSF by itskimffs (github.com/itskimffs/KimTel-Core-BSF,
// commit 2116635), used with permission; changes in ORIGIN.md.

package guss

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

// What the itskimffs fork of vectorcore-hss sends, with a second USS and a lifetime.
const doc = `<?xml version="1.0" encoding="UTF-8"?>
<guss xmlns="urn:3gpp:gba:GBAGUSSSchema-R9:2010-02" id="001010000182738@ims.mnc001.mcc001.3gppnetwork.org"><bsfInfo><uiccType>GBA</uiccType><lifeTime>3600</lifeTime></bsfInfo><ussList><uss id="0" type="0"><uids><uid>tel:+15550104444</uid><uid>sip:+15550104444@ims.mnc001.mcc001.3gppnetwork.org</uid></uids><flags></flags></uss><uss id="1" type="1" nafGroup="a&amp;b"><uids><uid>sip:x@y</uid></uids><flags><flag>1</flag></flags></uss></ussList></guss>`

type list struct {
	XMLName xml.Name
	USS     []struct {
		XMLName xml.Name
		ID      string `xml:"id,attr"`
		Group   string `xml:"nafGroup,attr"`
		UIDs    struct {
			XMLName xml.Name
			UID     []string `xml:"uid"`
		} `xml:"uids"`
		Flags []string `xml:"flags>flag"`
	} `xml:"uss"`
}

func read(t *testing.T, b []byte) (l list) {
	t.Helper()
	if err := xml.Unmarshal(b, &l); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return l
}

func TestParseAndSelect(t *testing.T) {
	// The same document with a prefix for the namespace: the USSs must still stand by themselves.
	prefixed := strings.NewReplacer("</", "</g:", "<?", "<?", "<", "<g:", `xmlns="`, `xmlns:g="`).Replace(strings.TrimPrefix(doc, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"))
	for _, d := range []string{doc, prefixed} {
		g, err := Parse([]byte(d))
		if err != nil {
			t.Fatal(err)
		}
		if g.UICCType != "GBA" || g.Lifetime != time.Hour || len(g.USS) != 2 {
			t.Fatalf("%+v", g)
		}
		// No service asked for: the unspecific one.
		got := read(t, g.Select(nil))
		if got.XMLName.Space != Namespace || got.XMLName.Local != "ussList" || len(got.USS) != 1 || got.USS[0].ID != "0" ||
			got.USS[0].UIDs.XMLName.Space != Namespace ||
			strings.Join(got.USS[0].UIDs.UID, " ") != "tel:+15550104444 sip:+15550104444@ims.mnc001.mcc001.3gppnetwork.org" {
			t.Errorf("%s", g.Select(nil))
		}
		both := read(t, g.Select([]string{"1", "0"}))
		if len(both.USS) != 2 || both.USS[1].Group != "a&b" || len(both.USS[1].Flags) != 1 || both.USS[1].Flags[0] != "1" {
			t.Errorf("%+v", both)
		}
		if g.Select([]string{"4"}) != nil {
			t.Error("a USS for a service the user has none for")
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for _, d := range []string{``, `<ussList/>`, `<guss><ussList><uss type="0"/></ussList></guss>`, `not xml`, `<guss>`, `<guss/><guss/>`,
		`<guss><bsfInfo><lifeTime>0</lifeTime></bsfInfo></guss>`, `<guss><bsfInfo><lifeTime>9223372036854775807</lifeTime></bsfInfo></guss>`} {
		if _, err := Parse([]byte(d)); err == nil {
			t.Errorf("accepted %s", d)
		}
	}
	if g, err := Parse([]byte(`<guss xmlns="` + Namespace + `"><ussList/></guss>`)); err != nil || g.Lifetime != 0 || g.Select(nil) != nil {
		t.Errorf("empty: %+v %v", g, err)
	}
}

// Whatever Parse accepts gives a list that is XML.
func FuzzParse(f *testing.F) {
	f.Add([]byte(doc))
	f.Add([]byte(`<g:guss xmlns:g="u"><g:ussList><g:uss id="0" type="0"><g:uids a:b="c"/></g:uss></g:ussList></g:guss>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := Parse(b)
		if err != nil || len(g.USS) == 0 {
			return
		}
		var ids []string
		for _, u := range g.USS {
			ids = append(ids, u.ID)
		}
		l := list{}
		if err := xml.Unmarshal(g.Select(ids), &l); err != nil {
			t.Fatalf("%v: %q", err, g.Select(ids))
		}
	})
}

// A document as large as a Diameter message may be, nested or wide, is read in little time.
func TestParseLarge(t *testing.T) {
	for name, body := range map[string]string{
		"nested": strings.Repeat("<a>", 1<<14) + strings.Repeat("</a>", 1<<14),
		"wide":   strings.Repeat(`<a b="c"/>`, 1<<13),
		"spaces": strings.Repeat(`<a xmlns:p="q" p:b="c"/>`, 1<<12),
	} {
		start := time.Now()
		_, err := Parse([]byte(`<guss><ussList><uss id="0" type="0">` + body + `</uss></ussList></guss>`))
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: %v (%v)", name, d, err)
		} else {
			t.Log(name, d, err)
		}
	}
}

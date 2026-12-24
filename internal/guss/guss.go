// Derived from KimTel-Core-BSF by itskimffs (github.com/itskimffs/KimTel-Core-BSF,
// commit 2116635), used with permission; changes in ORIGIN.md.

// Package guss reads the GBA user security settings the HSS sends over Zh, and writes the USS list the BSF sends to a
// NAF over Zn (TS 29.109 Annex A).
package guss

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Namespace is the GUSS schema of TS 29.109 Annex A.
const Namespace = "urn:3gpp:gba:GBAGUSSSchema-R9:2010-02"

// DefaultService is the GAA service identifier used when a NAF asks for none: the unspecific service (TS 29.109
// Annex B, "Default value is 0").
const DefaultService = "0"

// maxLifetime bounds lifeTime (an xs:integer without a limit) to what a time.Duration can hold and Key-ExpiryTime, 32
// bits of seconds, can carry.
const maxLifetime = 10 * 365 * 24 * 60 * 60 // seconds

// GUSS is what the BSF keeps from the HSS's GUSS.
type GUSS struct {
	UICCType string        // GBA or GBA_U; empty means GBA
	Lifetime time.Duration // the user's key lifetime, 0 when the HSS gives none
	USS      []USS
}

// USS is one user security setting. Body is the element's content (uids, flags and Extension), written so that it
// stands by itself: every element names its namespace.
type USS struct {
	ID       string
	Type     string
	NAFGroup string
	Body     []byte
}

// Parse reads a guss document (the root element for Zh).
func Parse(doc []byte) (GUSS, error) {
	var out GUSS
	d := xml.NewDecoder(bytes.NewReader(doc))
	root, err := next(d)
	if err != nil {
		return GUSS{}, err
	}
	if root == nil || root.Name.Local != "guss" {
		return GUSS{}, errors.New("the root element is not guss")
	}
	for {
		e, err := next(d)
		if err != nil {
			return GUSS{}, err
		}
		if e == nil {
			break
		}
		switch e.Name.Local {
		case "bsfInfo":
			var b struct {
				UICCType string `xml:"uiccType"`
				LifeTime *int64 `xml:"lifeTime"`
			}
			if err := d.DecodeElement(&b, e); err != nil {
				return GUSS{}, err
			}
			out.UICCType = strings.TrimSpace(b.UICCType)
			if l := b.LifeTime; l != nil {
				if *l <= 0 || *l > maxLifetime {
					return GUSS{}, fmt.Errorf("lifeTime %d", *l)
				}
				out.Lifetime = time.Duration(*l) * time.Second
			}
		case "ussList":
			for {
				u, err := next(d)
				if err != nil {
					return GUSS{}, err
				}
				if u == nil {
					break
				}
				if u.Name.Local != "uss" {
					if err := d.Skip(); err != nil {
						return GUSS{}, err
					}
					continue
				}
				uss, err := readUSS(d, u)
				if err != nil {
					return GUSS{}, err
				}
				out.USS = append(out.USS, uss)
			}
		default:
			if err := d.Skip(); err != nil {
				return GUSS{}, err
			}
		}
	}
	// Nothing but white space and comments may follow.
	if e, err := next(d); e != nil || !errors.Is(err, io.EOF) {
		return GUSS{}, errors.New("text after the guss element")
	}
	return out, nil
}

// next returns the next element that starts, or nil at the end of the element that holds it.
func next(d *xml.Decoder) (*xml.StartElement, error) {
	for {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch t := t.(type) {
		case xml.StartElement:
			return &t, nil
		case xml.EndElement:
			return nil, nil
		}
	}
}

func readUSS(d *xml.Decoder, start *xml.StartElement) (USS, error) {
	var u USS
	for _, a := range start.Attr {
		if a.Name.Space != "" {
			continue
		}
		switch a.Name.Local {
		case "id":
			u.ID = a.Value
		case "type":
			u.Type = a.Value
		case "nafGroup":
			u.NAFGroup = a.Value
		}
	}
	if u.ID == "" || u.Type == "" {
		return USS{}, errors.New("uss without id or type")
	}
	var b bytes.Buffer
	enc := xml.NewEncoder(&b)
	for depth := 0; ; {
		t, err := d.Token()
		if err != nil {
			return USS{}, err
		}
		switch x := t.(type) {
		case xml.StartElement:
			depth++
			// The encoder declares each element's namespace itself.
			var attrs []xml.Attr
			for _, a := range x.Attr {
				if a.Name.Space != "xmlns" && (a.Name.Space != "" || a.Name.Local != "xmlns") {
					attrs = append(attrs, a)
				}
			}
			x.Attr = attrs
			t = x
		case xml.EndElement:
			if depth == 0 {
				if err := enc.Flush(); err != nil {
					return USS{}, err
				}
				u.Body = b.Bytes()
				return u, wellFormed(u.Body)
			}
			depth--
		case xml.Comment, xml.ProcInst, xml.Directive:
			continue
		}
		if err := enc.EncodeToken(t); err != nil {
			return USS{}, err
		}
	}
}

// wellFormed reports whether b reads as XML again: the decoder accepts some names (a prefix before a digit) that are no
// names without their prefix.
func wellFormed(b []byte) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		if _, err := d.Token(); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
	}
}

// Select returns a ussList document with the USSs whose id is one of the services, or nil when none is. The BSF uses
// no NAF groups, so nafGroup does not take part in the choice (TS 29.109 §5.2: only "if NAF grouping is used").
func (g GUSS) Select(services []string) []byte {
	if len(services) == 0 {
		services = []string{DefaultService}
	}
	want := map[string]bool{}
	for _, s := range services {
		want[s] = true
	}
	var b bytes.Buffer
	for _, u := range g.USS {
		if !want[u.ID] {
			continue
		}
		b.WriteString(`<uss id="`)
		_ = xml.EscapeText(&b, []byte(u.ID))
		b.WriteString(`" type="`)
		_ = xml.EscapeText(&b, []byte(u.Type))
		if u.NAFGroup != "" {
			b.WriteString(`" nafGroup="`)
			_ = xml.EscapeText(&b, []byte(u.NAFGroup))
		}
		b.WriteString(`">`)
		b.Write(u.Body)
		b.WriteString(`</uss>`)
	}
	if b.Len() == 0 {
		return nil
	}
	return []byte(xml.Header + `<ussList xmlns="` + Namespace + `">` + b.String() + `</ussList>`)
}

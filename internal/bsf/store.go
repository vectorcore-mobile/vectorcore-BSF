// Derived from KimTel-Core-BSF by itskimffs (github.com/itskimffs/KimTel-Core-BSF,
// commit 2116635), used with permission; changes in ORIGIN.md.

// Package bsf is the bootstrapping server function: Ub towards the phones, the bootstrapping sessions, and Zn towards
// the NAFs.
package bsf

import (
	"sync"
	"time"

	"vectorcore-bsf/internal/guss"
	"vectorcore-bsf/internal/zh"
)

// Session is a bootstrapping: the tuple <B-TID, IMPI, Ks, key lifetime, bootstrapinfo creation time,
// GBA-UserSecSettings> of TS 29.109 §5.2 step 2.
type Session struct {
	BTID    string
	IMPI    string
	RAND    []byte
	Ks      []byte // CK || IK
	Created time.Time
	Expires time.Time
	GUSS    guss.GUSS // empty when the HSS sent none
}

// challenge is a 401 the phone has not answered yet.
type challenge struct {
	impi, realm string
	vector      zh.Vector
	expires     time.Time
}

// Store keeps the sessions and the open challenges in memory. A restart loses them: the phones bootstrap again when a
// NAF answers that the B-TID is unknown (TS 29.109 §6.2.2.3). An earlier session of the same IMPI is kept until it
// expires, so a NAF that got the old B-TID just before a new bootstrapping still finds it.
type Store struct {
	mu         sync.Mutex
	sessions   map[string]Session   // by B-TID
	challenges map[string]challenge // by nonce
}

// NewStore makes an empty store.
func NewStore() *Store {
	return &Store{sessions: map[string]Session{}, challenges: map[string]challenge{}}
}

// Lookup finds a session that has not expired.
func (s *Store) Lookup(btid string, now time.Time) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[btid]
	if !ok || !now.Before(session.Expires) {
		return Session{}, false
	}
	return session, true
}

// Len counts the sessions and the open challenges, expired ones not cleaned yet included.
func (s *Store) Len() (sessions, challenges int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions), len(s.challenges)
}

func (s *Store) put(session Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[session.BTID] = session
}

func (s *Store) open(nonce string, c challenge) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.challenges[nonce] = c
}

// take removes and returns an open challenge, so that a nonce is answered once.
func (s *Store) take(nonce string, now time.Time) (challenge, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.challenges[nonce]
	delete(s.challenges, nonce)
	return c, ok && now.Before(c.expires)
}

// Clean removes what has expired.
func (s *Store) Clean(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for btid, session := range s.sessions {
		if !now.Before(session.Expires) {
			delete(s.sessions, btid)
		}
	}
	for nonce, c := range s.challenges {
		if !now.Before(c.expires) {
			delete(s.challenges, nonce)
		}
	}
}

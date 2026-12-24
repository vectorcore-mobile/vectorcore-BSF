package bsf

import (
	"net/netip"
	"sync"
	"time"
)

// Limits bound the challenges per minute. Anyone who reaches Ub can ask for one without proving anything, and each
// costs a vector from the HSS and moves the user's SQN. No specification sets numbers: they are the operator's.
type Limits struct {
	PerUser    int // for one identity
	PerAddress int // from one address (IPv6: one /64)
	Total      int
}

// limiter counts with token buckets: each holds a minute's number and fills at that rate.
type limiter struct {
	mu      sync.Mutex
	total   bucket
	users   map[string]*bucket
	address map[netip.Prefix]*bucket
}

type bucket struct {
	used float64 // tokens taken and not yet filled again
	at   time.Time
}

func newLimiter() *limiter {
	return &limiter{users: map[string]*bucket{}, address: map[netip.Prefix]*bucket{}}
}

func (b *bucket) fill(perMinute int, now time.Time) {
	if d := now.Sub(b.at); d > 0 {
		b.used = max(0, b.used-d.Minutes()*float64(perMinute))
		b.at = now
	}
}

// allow takes one token from each bucket, or none and names the limit that is reached.
func (l *limiter) allow(set Limits, user string, from netip.Addr, now time.Time) (limit string) {
	bits := 32
	if from.Is6() {
		bits = 64
	}
	net, _ := from.Prefix(bits)
	l.mu.Lock()
	defer l.mu.Unlock()
	u, a := l.users[user], l.address[net]
	if u == nil {
		u = &bucket{}
	}
	if a == nil {
		a = &bucket{}
	}
	l.total.fill(set.Total, now)
	u.fill(set.PerUser, now)
	a.fill(set.PerAddress, now)
	switch {
	case a.used+1 > float64(set.PerAddress):
		return "address"
	case u.used+1 > float64(set.PerUser):
		return "user"
	case l.total.used+1 > float64(set.Total):
		return "total"
	}
	l.total.used++
	u.used++
	a.used++
	l.users[user], l.address[net] = u, a
	return ""
}

// clean forgets the buckets that are full again.
func (l *limiter) clean(set Limits, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.users {
		if b.fill(set.PerUser, now); b.used == 0 {
			delete(l.users, k)
		}
	}
	for k, b := range l.address {
		if b.fill(set.PerAddress, now); b.used == 0 {
			delete(l.address, k)
		}
	}
}

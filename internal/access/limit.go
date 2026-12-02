package access

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// The login limit: failures per client address in a sliding window.
const (
	MaxFailures   = 10
	FailureWindow = 15 * time.Minute
	maxTracked    = 10000 // addresses remembered; the oldest go first
)

// Limiter counts failed logins per client: an IPv4 address, or an IPv6
// address's /64, the block a host is normally given (counted per address,
// a client holding a /64 would have 10 failures for each of its addresses).
// It lives in memory: a restart forgets it.
type Limiter struct {
	now func() time.Time
	mu  sync.Mutex
	// fails holds each address's failure times, oldest first; order lists
	// the addresses by their first tracked failure, for eviction.
	fails map[string][]failure
	order []string
	// pending counts each address's attempts allowed but not yet settled:
	// they count against the limit, so a burst cannot pass Allow before any
	// of its failures is recorded.
	pending map[string]int
}

// failure is one failed attempt: when, and against which account. The name is
// attacker-chosen, so only its SHA-256 digest is kept (fixed size, whatever
// was typed); named false means no account.
type failure struct {
	at      time.Time
	account [sha256.Size]byte
	named   bool
}

// accountKey is the digest kept for an account name; named is false for "".
func accountKey(account string) (d [sha256.Size]byte, named bool) {
	if account == "" {
		return d, false
	}
	return sha256.Sum256([]byte(account)), true
}

// NewLimiter returns a limiter; now is the clock (nil: time.Now).
func NewLimiter(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{now: now, fails: map[string][]failure{}, pending: map[string]int{}}
}

// limitKey is what the limit counts addr under: an IPv6 address's /64,
// anything else (IPv4, an IPv4-mapped address, a name) as it is.
func limitKey(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is6() || a.Is4In6() {
		return addr
	}
	p, err := a.WithZone("").Prefix(64)
	if err != nil {
		return addr
	}
	return p.String()
}

// recent drops the failures of addr older than the window; the lock is held.
func (l *Limiter) recent(addr string, now time.Time) []failure {
	fs := l.fails[addr]
	i := 0
	for i < len(fs) && now.Sub(fs[i].at) >= FailureWindow {
		i++
	}
	fs = fs[i:]
	if len(fs) == 0 {
		delete(l.fails, addr)
	} else {
		l.fails[addr] = fs
	}
	return fs
}

// Allow reports whether addr may try to log in now, and reserves the
// attempt: every allowed attempt is settled once, by Fail, Success or
// Release. When not allowed, wait is how long until it may be (at least a
// second while the attempts in flight are unsettled).
func (l *Limiter) Allow(addr string) (ok bool, wait time.Duration) {
	addr = limitKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	fs := l.recent(addr, now)
	if len(fs)+l.pending[addr] < MaxFailures {
		l.pending[addr]++
		return true, 0
	}
	if len(fs) < MaxFailures {
		return false, time.Second
	}
	return false, fs[len(fs)-MaxFailures].at.Add(FailureWindow).Sub(now)
}

// settle ends one reserved attempt of addr; the lock is held.
func (l *Limiter) settle(addr string) {
	if l.pending[addr] <= 1 {
		delete(l.pending, addr)
	} else {
		l.pending[addr]--
	}
}

// Release settles an allowed attempt that neither failed nor succeeded (the
// server was busy or failed).
func (l *Limiter) Release(addr string) {
	addr = limitKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.settle(addr)
}

// Fail settles an allowed attempt as a failed login from addr against no
// account.
func (l *Limiter) Fail(addr string) { l.FailFor(addr, "") }

// FailFor settles an allowed attempt as a failed login from addr against
// account (the name as Auth.Login looks it up; "" is none), kept as a
// digest.
func (l *Limiter) FailFor(addr, account string) {
	addr = limitKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.settle(addr)
	now := l.now()
	if _, known := l.fails[addr]; !known {
		for len(l.fails) >= maxTracked && len(l.order) > 0 {
			delete(l.fails, l.order[0])
			l.order = l.order[1:]
		}
		l.order = append(l.order, addr)
	}
	d, named := accountKey(account)
	l.fails[addr] = append(l.recent(addr, now), failure{now, d, named})
	if len(l.order) > 2*maxTracked { // drop names of addresses already forgotten
		kept := l.order[:0]
		for _, a := range l.order {
			if _, ok := l.fails[a]; ok {
				kept = append(kept, a)
			}
		}
		l.order = kept
	}
}

// Success settles an allowed attempt as a login and clears addr's
// failures (for IPv6, its /64's), whichever account they were against.
func (l *Limiter) Success(addr string) {
	addr = limitKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.settle(addr)
	delete(l.fails, addr)
}

// SuccessFor settles an allowed attempt as a login as account from addr. It
// clears addr's failures against that account and those against no account:
// those guess no password, and a refusal before a sign-in (an invalid name, a
// provider refusal that named no user) must not lock out the person who then
// signs in. Failures against any other named account, existing or not, are
// never cleared. Accounts are compared by digest.
func (l *Limiter) SuccessFor(addr, account string) {
	addr = limitKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.settle(addr)
	fs := l.recent(addr, l.now())
	d, named := accountKey(account)
	kept := make([]failure, 0, len(fs))
	for _, f := range fs {
		if f.named && !(named && f.account == d) {
			kept = append(kept, f)
		}
	}
	if len(kept) == 0 {
		delete(l.fails, addr)
	} else {
		l.fails[addr] = kept
	}
}

// Proxies are the reverse proxies whose X-Forwarded-For is believed.
type Proxies []netip.Prefix

// ParseProxies reads a comma-separated list of addresses and CIDRs.
func ParseProxies(s string) (Proxies, error) {
	var out Proxies
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(part)
		if err != nil {
			return nil, fmt.Errorf("%q is neither an IP address nor a CIDR", part)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

func (ps Proxies) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ForwardedHTTPS reports whether a trusted proxy says the request reached it
// over TLS: the peer is one of ps and the last X-Forwarded-Proto is https.
func ForwardedHTTPS(r *http.Request, ps Proxies) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !ps.trusted(peer) {
		return false
	}
	vs := r.Header.Values("X-Forwarded-Proto")
	if len(vs) == 0 {
		return false
	}
	parts := strings.Split(vs[len(vs)-1], ",")
	return strings.EqualFold(strings.TrimSpace(parts[len(parts)-1]), "https")
}

// ClientAddr is the address a request came from: the TCP peer, or, when the
// peer is a trusted proxy, the rightmost address of X-Forwarded-For that is
// not one (a client can prepend anything; only the proxies' entries count).
func ClientAddr(r *http.Request, ps Proxies) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || len(ps) == 0 || !ps.trusted(peer) {
		return host
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return host // a damaged header: fall back to the peer
		}
		if !ps.trusted(a) {
			return a.Unmap().String()
		}
	}
	return host
}

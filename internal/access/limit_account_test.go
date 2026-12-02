package access

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// These tests expect two methods next to Fail and Success, which keep their
// meaning for "no account" (the existing tests call them unchanged):
//
//	func (l *Limiter) FailFor(addr, account string)
//	func (l *Limiter) SuccessFor(addr, account string)
//
// account is the name as Auth.Login looks it up (lower case, trimmed); ""
// is no account.

// tries makes n attempts from addr that fail against account.
func tries(t *testing.T, l *Limiter, addr, account string, n int) {
	t.Helper()
	for i := range n {
		if ok, _ := l.Allow(addr); !ok {
			t.Fatalf("attempt %d against %q from %s refused", i+1, account, addr)
		}
		l.FailFor(addr, account)
	}
}

// loginAs is a successful login as account from addr.
func loginAs(t *testing.T, l *Limiter, addr, account string) {
	t.Helper()
	if ok, _ := l.Allow(addr); !ok {
		t.Fatalf("login as %q from %s refused", account, addr)
	}
	l.SuccessFor(addr, account)
}

// Client addresses: an IPv4 address, and two addresses of one IPv6 /64.
var accountClients = []struct {
	name, first, second string
}{
	{"ipv4", "203.0.113.1", "203.0.113.1"},
	{"ipv6 /64", "2001:db8:1:2::1", "2001:db8:1:2:aaaa::99"},
}

// Pairs of accounts: failures against the first, a login as the second.
var accountPairs = [][2]string{{"bob", "ann"}, {"carol", "dave"}, {"ann", "bob"}, {"x", "y"}}

// AC-1: a login as one account does not clear the failures against another.
func TestLimiterAC1LoginDoesNotClearOtherAccount(t *testing.T) {
	for _, c := range accountClients {
		for _, p := range accountPairs {
			t.Run(c.name+"/"+p[0]+"-"+p[1], func(t *testing.T) {
				l := NewLimiter(nil)
				tries(t, l, c.first, p[0], MaxFailures-1)
				loginAs(t, l, c.second, p[1])
				tries(t, l, c.first, p[0], 1)
				if ok, wait := l.Allow(c.second); ok || wait <= 0 {
					t.Fatalf("after 10 failures and a login as another account: %v %v", ok, wait)
				}
			})
		}
	}
}

// AC-2: a login as an account clears the failures against it.
func TestLimiterAC2LoginClearsOwnFailures(t *testing.T) {
	for _, c := range accountClients {
		for _, name := range []string{"ann", "bob", "carol"} {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				l := NewLimiter(nil)
				tries(t, l, c.first, name, MaxFailures-1)
				loginAs(t, l, c.second, name)
				tries(t, l, c.second, name, MaxFailures-1)
				if ok, _ := l.Allow(c.first); !ok {
					t.Fatal("9 failures after a login are limited")
				}
			})
		}
	}
	// Two accounts' own failures, each cleared by its own login only.
	l := NewLimiter(nil)
	tries(t, l, "203.0.113.1", "ann", 4)
	tries(t, l, "203.0.113.1", "bob", 4)
	loginAs(t, l, "203.0.113.1", "ann")
	loginAs(t, l, "203.0.113.1", "bob")
	tries(t, l, "203.0.113.1", "ann", MaxFailures-1)
}

// AC-3: 10 failures against any mix of accounts limit the client, for the
// same window, whichever client it is (IPv4, two addresses of an IPv6 /64).
func TestLimiterAC3MixedAccounts(t *testing.T) {
	for _, addrs := range [][2]string{
		{"203.0.113.9", "203.0.113.9"},
		{"198.51.100.20", "198.51.100.20"},
		{"2001:db8:1:2::1", "2001:db8:1:2:aaaa::99"},
		{"2001:db8:7:8::5", "2001:db8:7:8::6"},
	} {
		t.Run(addrs[0], func(t *testing.T) {
			c := &clock{time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
			l := NewLimiter(c.now)
			accounts := []string{"ann", "bob", "nobody-1", "", "nobody-2", "ann", "", "bob", "nobody-3", "ann"}
			for i, a := range accounts {
				tries(t, l, addrs[i%2], a, 1)
				if i < len(accounts)-1 {
					c.t = c.t.Add(time.Minute)
				}
			}
			// The first failure was 9 minutes ago: it leaves the window in 6.
			ok, wait := l.Allow(addrs[1])
			if ok || wait != 6*time.Minute {
				t.Fatalf("after 10 mixed failures: %v %v", ok, wait)
			}
			if ok, _ := l.Allow("192.0.2.77"); !ok {
				t.Fatal("another client limited")
			}
			c.t = c.t.Add(6*time.Minute - time.Second)
			if ok, _ := l.Allow(addrs[0]); ok {
				t.Fatal("allowed before the window slid")
			}
			c.t = c.t.Add(time.Second)
			if ok, _ := l.Allow(addrs[0]); !ok {
				t.Fatal("still limited after the window slid")
			}
		})
	}
}

// Generated inputs, from a seeded source whose seed is logged.

func seeded(t *testing.T) *rand.Rand {
	t.Helper()
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	return rand.New(rand.NewSource(seed))
}

func genName(r *rand.Rand) string { return fmt.Sprintf("u%08x", r.Uint32()) }

func genV4(r *rand.Rand) string {
	return fmt.Sprintf("%d.%d.%d.%d", 1+r.Intn(222), r.Intn(256), r.Intn(256), 1+r.Intn(254))
}

// genV6Pair is two different addresses of one random /64.
func genV6Pair(r *rand.Rand) (string, string) {
	p := fmt.Sprintf("2001:db8:%x:%x", r.Intn(0x10000), r.Intn(0x10000))
	return fmt.Sprintf("%s::%x", p, 1+r.Intn(0xffff)), fmt.Sprintf("%s:%x::%x", p, 1+r.Intn(0xffff), 1+r.Intn(0xffff))
}

// genClient is an IPv4 address (twice) or two addresses of one IPv6 /64.
func genClient(r *rand.Rand) (string, string) {
	if r.Intn(2) == 0 {
		a := genV4(r)
		return a, a
	}
	return genV6Pair(r)
}

// AC-1 with generated accounts and clients.
func TestLimiterAC1Generated(t *testing.T) {
	r := seeded(t)
	for range 30 {
		a, b := genName(r), genName(r)
		c1, c2 := genClient(r)
		l := NewLimiter(nil)
		tries(t, l, c1, a, MaxFailures-1)
		loginAs(t, l, c2, b)
		tries(t, l, c1, a, 1)
		if ok, _ := l.Allow(c2); ok {
			t.Fatalf("login as %s cleared the failures against %s from %s", b, a, c1)
		}
	}
}

// AC-2 with generated accounts and clients.
func TestLimiterAC2Generated(t *testing.T) {
	r := seeded(t)
	for range 30 {
		a, b := genName(r), genName(r)
		c1, c2 := genClient(r)
		l := NewLimiter(nil)
		tries(t, l, c1, a, MaxFailures-1)
		tries(t, l, c1, b, 0)
		loginAs(t, l, c2, a)
		tries(t, l, c2, a, MaxFailures-1)
	}
}

// AC-3 with generated clients and mixes of accounts: the window and the wait
// are the same for each.
func TestLimiterAC3Generated(t *testing.T) {
	r := seeded(t)
	for range 20 {
		c := &clock{time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
		l := NewLimiter(c.now)
		c1, c2 := genClient(r)
		gap := time.Duration(1+r.Intn(60)) * time.Second
		for i := range MaxFailures {
			account := ""
			if r.Intn(4) > 0 {
				account = genName(r)
			}
			addr := c1
			if i%2 == 1 {
				addr = c2
			}
			tries(t, l, addr, account, 1)
			if i < MaxFailures-1 {
				c.t = c.t.Add(gap)
			}
		}
		want := FailureWindow - time.Duration(MaxFailures-1)*gap
		if ok, wait := l.Allow(c2); ok || wait != want {
			t.Fatalf("after 10 mixed failures from %s / %s: %v %v, want wait %v", c1, c2, ok, wait, want)
		}
		c.t = c.t.Add(want)
		if ok, _ := l.Allow(c1); !ok {
			t.Fatalf("still limited after the window slid for %s", c1)
		}
	}
}

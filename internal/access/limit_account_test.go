package access

import (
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

// AC-1: a login as A does not clear the failures against B.
func TestLimiterAC1LoginDoesNotClearOtherAccount(t *testing.T) {
	for _, c := range accountClients {
		t.Run(c.name, func(t *testing.T) {
			l := NewLimiter(nil)
			tries(t, l, c.first, "bob", MaxFailures-1)
			loginAs(t, l, c.second, "ann")
			tries(t, l, c.first, "bob", 1)
			if ok, wait := l.Allow(c.second); ok || wait <= 0 {
				t.Fatalf("after 10 failures and a login as another account: %v %v", ok, wait)
			}
		})
	}
}

// AC-2: a login as A clears the failures against A.
func TestLimiterAC2LoginClearsOwnFailures(t *testing.T) {
	for _, c := range accountClients {
		t.Run(c.name, func(t *testing.T) {
			l := NewLimiter(nil)
			tries(t, l, c.first, "ann", MaxFailures-1)
			loginAs(t, l, c.second, "ann")
			tries(t, l, c.second, "ann", MaxFailures-1)
			if ok, _ := l.Allow(c.first); !ok {
				t.Fatal("9 failures after a login are limited")
			}
		})
	}
}

// AC-3: 10 failures against any mix of accounts limit the client,
// for the same window.
func TestLimiterAC3MixedAccounts(t *testing.T) {
	c := &clock{time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	l := NewLimiter(c.now)
	accounts := []string{"ann", "bob", "nobody-1", "", "nobody-2", "ann", "", "bob", "nobody-3", "ann"}
	for i, a := range accounts {
		tries(t, l, "203.0.113.9", a, 1)
		if i < len(accounts)-1 {
			c.t = c.t.Add(time.Minute)
		}
	}
	// The first failure was 9 minutes ago: it leaves the window in 6.
	ok, wait := l.Allow("203.0.113.9")
	if ok || wait != 6*time.Minute {
		t.Fatalf("after 10 mixed failures: %v %v", ok, wait)
	}
	if ok, _ := l.Allow("203.0.113.10"); !ok {
		t.Fatal("another address limited")
	}
	c.t = c.t.Add(6 * time.Minute)
	if ok, _ := l.Allow("203.0.113.9"); !ok {
		t.Fatal("still limited after the window slid")
	}
}

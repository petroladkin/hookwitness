package access

import (
	"fmt"
	"testing"
)

// AC-1: a login as A clears only the client's failures against A; the
// failures against B stay counted exactly.
func TestLimiterAC1LoginKeepsOtherAccountCountExact(t *testing.T) {
	for _, c := range accountClients {
		for a := 1; a < MaxFailures; a++ {
			for b := 1; b < MaxFailures; b++ {
				if a+b >= MaxFailures {
					continue // together they would reach the limit before the login
				}
				t.Run(fmt.Sprintf("%s/a%d-b%d", c.name, a, b), func(t *testing.T) {
					l := NewLimiter(nil)
					tries(t, l, c.first, "ann", a)
					tries(t, l, c.first, "bob", b)
					loginAs(t, l, c.second, "ann")
					// ann's failures are gone: only bob's b remain.
					for i := b; i < MaxFailures; i++ {
						if ok, _ := l.Allow(c.second); !ok {
							t.Fatalf("refused with %d failures", i)
						}
						l.FailFor(c.second, "bob")
					}
					if ok, wait := l.Allow(c.first); ok || wait <= 0 {
						t.Fatalf("not refused after %d failures against bob: %v %v", MaxFailures, ok, wait)
					}
				})
			}
		}
	}
}

// AC-1: with fewer failures than the limit left, the limit is not reached early.
func TestLimiterAC1LoginKeepsOtherAccountCountNotEarly(t *testing.T) {
	for b := 1; b < MaxFailures; b++ {
		l := NewLimiter(nil)
		tries(t, l, "203.0.113.5", "ann", MaxFailures-1-b)
		tries(t, l, "203.0.113.5", "bob", b)
		loginAs(t, l, "203.0.113.5", "ann")
		tries(t, l, "203.0.113.5", "bob", MaxFailures-b-1)
		if ok, _ := l.Allow("203.0.113.5"); !ok {
			t.Fatalf("b=%d: refused at %d failures", b, MaxFailures-1)
		}
	}
}

// A login as A clears only the client's failures against A: those against no
// account stay counted, like those against any other account.
func TestLimiterLoginKeepsNoAccountFailures(t *testing.T) {
	for _, c := range accountClients {
		t.Run(c.name, func(t *testing.T) {
			l := NewLimiter(nil)
			tries(t, l, c.first, "", MaxFailures-1)
			loginAs(t, l, c.second, "ann")
			if ok, _ := l.Allow(c.first); !ok {
				t.Fatalf("refused at %d failures", MaxFailures-1)
			}
			l.FailFor(c.second, "")
			if ok, wait := l.Allow(c.first); ok || wait <= 0 {
				t.Fatalf("not refused after %d failures against no account: %v %v", MaxFailures, ok, wait)
			}
		})
		t.Run(c.name+"/bypass closed", func(t *testing.T) {
			l := NewLimiter(nil)
			tries(t, l, c.first, "bob", MaxFailures-2)
			tries(t, l, c.first, "", 1)
			loginAs(t, l, c.second, "ann")
			if ok, _ := l.Allow(c.first); !ok {
				t.Fatalf("refused at %d failures", MaxFailures-1)
			}
			l.FailFor(c.first, "bob")
			if ok, wait := l.Allow(c.second); ok || wait <= 0 {
				t.Fatalf("not refused after %d failures: %v %v", MaxFailures, ok, wait)
			}
		})
	}
}

package web

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/petroladkin/hookwitness/internal/access"
	"github.com/petroladkin/hookwitness/internal/oidc/oidctest"
	"github.com/petroladkin/hookwitness/internal/store"
)

// loginFrom posts the login form as a client at remote ("ip:port").
func (e *accessEnv) loginFrom(remote, name, pw string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/admin/login", strings.NewReader(url.Values{"name": {name}, "password": {pw}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = remote
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

// The client addresses as ClientAddr sees them: an IPv4 address, and two
// addresses of one IPv6 /64.
var loginClients = []struct{ name, first, second string }{
	{"ipv4", "198.51.100.7:4000", "198.51.100.7:4001"},
	{"ipv6 /64", "[2001:db8:1:2::1]:4000", "[2001:db8:1:2:aaaa::99]:4001"},
}

func wrongFrom(t *testing.T, e *accessEnv, remote, name string, n int) {
	t.Helper()
	for i := range n {
		if rec := e.loginFrom(remote, name, "not the password"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong password %d against %q: %d", i+1, name, rec.Code)
		}
	}
}

// AC-1: a login as ann does not clear the failures against bob.
func TestLoginAC1LoginDoesNotClearOtherAccount(t *testing.T) {
	for _, c := range loginClients {
		for _, p := range [][2]string{{"bob", "ann"}, {"carol", "dave"}, {"ann", "bob"}} {
			t.Run(c.name+"/"+p[0]+"-"+p[1], func(t *testing.T) {
				e := newAccessEnv(t, "")
				for _, n := range []string{"ann", "bob", "carol", "dave"} {
					e.addUser(t, n, store.RoleUser, adminPW)
				}
				wrongFrom(t, e, c.first, p[0], access.MaxFailures-1)
				if rec := e.loginFrom(c.second, p[1], adminPW); rec.Code != http.StatusSeeOther {
					t.Fatalf("login as %s: %d", p[1], rec.Code)
				}
				wrongFrom(t, e, c.first, p[0], 1)
				rec := e.loginFrom(c.second, p[1], adminPW)
				if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
					t.Fatalf("attempt after 10 failures: %d", rec.Code)
				}
			})
		}
	}
}

// AC-2: a login as ann clears the failures against ann.
func TestLoginAC2LoginClearsOwnFailures(t *testing.T) {
	for _, c := range loginClients {
		for _, name := range []string{"ann", "bob"} {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				e := newAccessEnv(t, "")
				e.addUser(t, "ann", store.RoleAdmin, adminPW)
				e.addUser(t, "bob", store.RoleUser, adminPW)
				wrongFrom(t, e, c.first, name, access.MaxFailures-1)
				if rec := e.loginFrom(c.second, name, adminPW); rec.Code != http.StatusSeeOther {
					t.Fatalf("login as %s: %d", name, rec.Code)
				}
				wrongFrom(t, e, c.second, name, access.MaxFailures-1)
			})
		}
	}
}

// AC-3: 10 failures against a mix of accounts (existing, unknown,
// none) make the next attempt 429 with the 15 minute Retry-After.
func TestLoginAC3MixedAccounts(t *testing.T) {
	e := newAccessEnv(t, "")
	e.addUser(t, "ann", store.RoleAdmin, adminPW)
	for _, remotes := range [][2]string{
		{"198.51.100.8:4000", "198.51.100.8:4001"},
		{"203.0.113.80:4000", "203.0.113.80:4000"},
		{"[2001:db8:1:2::1]:4000", "[2001:db8:1:2:aaaa::99]:4001"},
		{"[2001:db8:7:8::5]:4000", "[2001:db8:7:8::6]:4001"},
	} {
		for i, name := range []string{"ann", "nobody", "", "ann", "ghost", "  ANN ", "", "nobody", "ann", "zed"} {
			if rec := e.loginFrom(remotes[i%2], name, "not the password"); rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s: failure %d against %q: %d", remotes[0], i+1, name, rec.Code)
			}
		}
		rec := e.loginFrom(remotes[1], "ann", adminPW)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("%s: 11th attempt: %d", remotes[0], rec.Code)
		}
		if n, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || n < 14*60 || n > 15*60+1 {
			t.Fatalf("%s: Retry-After %q", remotes[0], rec.Header().Get("Retry-After"))
		}
	}
}

// asClient is a browser whose requests carry X-Forwarded-For: ip, so that,
// with the test server's own address trusted as the proxy, the server sees
// the client at ip.
func asClient(ip string) *http.Client {
	b := browser()
	b.Transport = headerAdder{ip}
	return b
}

type headerAdder struct{ ip string }

func (h headerAdder) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", h.ip)
	return http.DefaultTransport.RoundTrip(r)
}

// failAs makes n wrong password attempts against name from the client ip.
func (e *oidcEnv) failAs(t *testing.T, ip, name string, n int) {
	t.Helper()
	b := asClient(ip)
	for i := range n {
		res, err := b.PostForm(e.srv.URL+e.pre+"/login", url.Values{"name": {name}, "password": {"not the password"}})
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong password %d against %q from %s: %d", i+1, name, ip, res.StatusCode)
		}
	}
}

// failAgainst makes n wrong password attempts against bob as the browser's
// client, through the live server.
func (e *oidcEnv) failAgainst(t *testing.T, name string, n int) {
	t.Helper()
	for i := range n {
		res, err := http.PostForm(e.srv.URL+e.pre+"/login", url.Values{"name": {name}, "password": {"not the password"}})
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong password %d against %q: %d", i+1, name, res.StatusCode)
		}
	}
}

// AC-4: a provider sign-in as ann clears only the failures against
// ann.
func TestOIDCSignInAC4ClearsOnlyTheSignedInUser(t *testing.T) {
	verified := oidctest.Ptr(true)
	t.Run("another account's failures stay", func(t *testing.T) {
		e := newOIDCEnv(t, "/admin")
		e.addUser(t, "ann", store.RoleAdmin, "ann@example.test")
		e.addUser(t, "bob", store.RoleUser, "bob@example.test")
		e.failAgainst(t, "bob", access.MaxFailures-1)
		e.idp.Next(oidctest.Claims{Subject: "sub-ann", Email: "ann@example.test", EmailVerified: verified})
		if got := e.signIn(t, browser(), "/admin/"); got.status != http.StatusSeeOther {
			t.Fatalf("sign-in: %d", got.status)
		}
		e.failAgainst(t, "bob", 1)
		e.idp.Next(oidctest.Claims{Subject: "sub-ann", Email: "ann@example.test", EmailVerified: verified})
		if got := e.signIn(t, browser(), "/admin/"); got.status != http.StatusTooManyRequests {
			t.Fatalf("sign-in after 10 failures: %d", got.status)
		}
	})
	t.Run("the user's own failures go", func(t *testing.T) {
		e := newOIDCEnv(t, "/admin")
		e.addUser(t, "ann", store.RoleAdmin, "ann@example.test")
		e.failAgainst(t, "ann", access.MaxFailures-1)
		e.idp.Next(oidctest.Claims{Subject: "sub-ann", Email: "ann@example.test", EmailVerified: verified})
		if got := e.signIn(t, browser(), "/admin/"); got.status != http.StatusSeeOther {
			t.Fatalf("sign-in: %d", got.status)
		}
		e.failAgainst(t, "ann", access.MaxFailures-1)
	})
	t.Run("a refusal clears nothing", func(t *testing.T) {
		e := newOIDCEnv(t, "/admin")
		e.addUser(t, "ann", store.RoleAdmin, "ann@example.test")
		if _, err := e.st.SignIn(t.Context(), store.SignInInput{Issuer: e.idp.URL, Subject: "ann-first", Provider: "test", Email: "ann@example.test", Verified: true}); err != nil {
			t.Fatal(err)
		}
		e.failAgainst(t, "ann", 5)
		e.idp.Next(oidctest.Claims{Subject: "ann-second", Email: "ann@example.test", EmailVerified: verified})
		if got := e.signIn(t, browser(), "/admin/"); got.status != http.StatusForbidden {
			t.Fatalf("linked_elsewhere: %d", got.status)
		}
		// 5 failures and the refusal (itself one) make 6; four more make 10.
		e.failAgainst(t, "ann", 4)
		res, err := http.PostForm(e.srv.URL+e.pre+"/login", url.Values{"name": {"ann"}, "password": {"a-password-of-the-test"}})
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("after 10 failures with a refusal between: %d", res.StatusCode)
		}
	})
	t.Run("another client's failures against the user stay", func(t *testing.T) {
		e := newOIDCEnv(t, "/admin")
		e.h.proxies = access.Proxies{netip.MustParsePrefix("127.0.0.1/32")}
		e.addUser(t, "ann", store.RoleAdmin, "ann@example.test")
		e.failAs(t, "198.51.100.2", "ann", access.MaxFailures-1)
		e.failAs(t, "198.51.100.1", "ann", 5)
		e.idp.Next(oidctest.Claims{Subject: "sub-ann", Email: "ann@example.test", EmailVerified: verified})
		if got := e.signIn(t, asClient("198.51.100.1"), "/admin/"); got.status != http.StatusSeeOther {
			t.Fatalf("sign-in from client 1: %d", got.status)
		}
		// Client 1's failures against ann went; client 2's stay.
		e.failAs(t, "198.51.100.1", "ann", access.MaxFailures-1)
		e.failAs(t, "198.51.100.2", "ann", 1)
		e.idp.Next(oidctest.Claims{Subject: "sub-ann", Email: "ann@example.test", EmailVerified: verified})
		if got := e.signIn(t, asClient("198.51.100.2"), "/admin/"); got.status != http.StatusTooManyRequests {
			t.Fatalf("sign-in from client 2 after its 10th failure: %d", got.status)
		}
	})
}

func seededWeb(t *testing.T) *rand.Rand {
	t.Helper()
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	return rand.New(rand.NewSource(seed))
}

func webName(r *rand.Rand) string { return fmt.Sprintf("u%08x", r.Uint32()) }

// webClient is two remote addresses of one client: an IPv4 address, or two
// addresses of one IPv6 /64.
func webClient(r *rand.Rand) (string, string) {
	if r.Intn(2) == 0 {
		a := fmt.Sprintf("198.51.%d.%d", r.Intn(256), 1+r.Intn(254))
		return a + ":4000", a + ":4001"
	}
	p := fmt.Sprintf("2001:db8:%x:%x", r.Intn(0x10000), r.Intn(0x10000))
	return fmt.Sprintf("[%s::%x]:4000", p, 1+r.Intn(0xffff)), fmt.Sprintf("[%s:%x::%x]:4001", p, 1+r.Intn(0xffff), 1+r.Intn(0xffff))
}

// AC-1 with accounts and clients made at test time.
func TestLoginAC1Generated(t *testing.T) {
	r := seededWeb(t)
	for range 3 {
		e := newAccessEnv(t, "")
		a, b := webName(r), webName(r)
		e.addUser(t, a, store.RoleUser, adminPW)
		e.addUser(t, b, store.RoleUser, adminPW)
		c1, c2 := webClient(r)
		wrongFrom(t, e, c1, b, access.MaxFailures-1)
		if rec := e.loginFrom(c2, a, adminPW); rec.Code != http.StatusSeeOther {
			t.Fatalf("login as %s: %d", a, rec.Code)
		}
		wrongFrom(t, e, c1, b, 1)
		if rec := e.loginFrom(c2, a, adminPW); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("%s %s: attempt after 10 failures: %d", c1, c2, rec.Code)
		}
	}
}

// AC-2 with accounts and clients made at test time.
func TestLoginAC2Generated(t *testing.T) {
	r := seededWeb(t)
	for range 3 {
		e := newAccessEnv(t, "")
		a := webName(r)
		e.addUser(t, a, store.RoleUser, adminPW)
		c1, c2 := webClient(r)
		wrongFrom(t, e, c1, a, access.MaxFailures-1)
		if rec := e.loginFrom(c2, a, adminPW); rec.Code != http.StatusSeeOther {
			t.Fatalf("login as %s: %d", a, rec.Code)
		}
		wrongFrom(t, e, c2, a, access.MaxFailures-1)
	}
}

// AC-3 with clients and accounts made at test time: the same 15 minutes.
func TestLoginAC3Generated(t *testing.T) {
	r := seededWeb(t)
	e := newAccessEnv(t, "")
	known := webName(r)
	e.addUser(t, known, store.RoleUser, adminPW)
	for range 4 {
		c1, c2 := webClient(r)
		for i := range access.MaxFailures {
			name := []string{known, webName(r), ""}[r.Intn(3)]
			remote := c1
			if i%2 == 1 {
				remote = c2
			}
			if rec := e.loginFrom(remote, name, "not the password"); rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s: failure %d against %q: %d", remote, i+1, name, rec.Code)
			}
		}
		rec := e.loginFrom(c2, known, adminPW)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("%s: 11th attempt: %d", c2, rec.Code)
		}
		if n, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || n < 14*60 || n > 15*60+1 {
			t.Fatalf("%s: Retry-After %q", c2, rec.Header().Get("Retry-After"))
		}
	}
}

// AC-4 for a second signed-in user, made at test time: a sign-in as them
// clears only the failures against them, per client.
func TestOIDCSignInAC4SecondUser(t *testing.T) {
	r := seededWeb(t)
	verified := oidctest.Ptr(true)
	one, two := webName(r), webName(r)
	setup := func(t *testing.T) *oidcEnv {
		e := newOIDCEnv(t, "/admin")
		e.h.proxies = access.Proxies{netip.MustParsePrefix("127.0.0.1/32")}
		e.addUser(t, one, store.RoleAdmin, one+"@example.test")
		e.addUser(t, two, store.RoleUser, two+"@example.test")
		return e
	}
	signIn := func(e *oidcEnv, ip, who string) signedIn {
		e.idp.Next(oidctest.Claims{Subject: "sub-" + who, Email: who + "@example.test", EmailVerified: verified})
		return e.signIn(t, asClient(ip), "/admin/")
	}
	t.Run("another account's failures stay", func(t *testing.T) {
		e := setup(t)
		e.failAs(t, "198.51.100.1", one, access.MaxFailures-1)
		if got := signIn(e, "198.51.100.1", two); got.status != http.StatusSeeOther {
			t.Fatalf("sign-in: %d", got.status)
		}
		e.failAs(t, "198.51.100.1", one, 1)
		if got := signIn(e, "198.51.100.1", two); got.status != http.StatusTooManyRequests {
			t.Fatalf("sign-in after 10 failures: %d", got.status)
		}
	})
	t.Run("the user's own failures go", func(t *testing.T) {
		e := setup(t)
		e.failAs(t, "198.51.100.1", two, access.MaxFailures-1)
		if got := signIn(e, "198.51.100.1", two); got.status != http.StatusSeeOther {
			t.Fatalf("sign-in: %d", got.status)
		}
		e.failAs(t, "198.51.100.1", two, access.MaxFailures-1)
	})
	t.Run("another client's failures against the user stay", func(t *testing.T) {
		e := setup(t)
		e.failAs(t, "198.51.100.2", two, access.MaxFailures-1)
		e.failAs(t, "198.51.100.1", two, 5)
		if got := signIn(e, "198.51.100.1", two); got.status != http.StatusSeeOther {
			t.Fatalf("sign-in from client 1: %d", got.status)
		}
		e.failAs(t, "198.51.100.1", two, access.MaxFailures-1)
		e.failAs(t, "198.51.100.2", two, 1)
		if got := signIn(e, "198.51.100.2", two); got.status != http.StatusTooManyRequests {
			t.Fatalf("sign-in from client 2 after its 10th failure: %d", got.status)
		}
	})
}

package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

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
		t.Run(c.name, func(t *testing.T) {
			e := newAccessEnv(t, "")
			e.addUser(t, "ann", store.RoleAdmin, adminPW)
			e.addUser(t, "bob", store.RoleUser, adminPW)
			wrongFrom(t, e, c.first, "bob", access.MaxFailures-1)
			if rec := e.loginFrom(c.second, "ann", adminPW); rec.Code != http.StatusSeeOther {
				t.Fatalf("login as ann: %d", rec.Code)
			}
			wrongFrom(t, e, c.first, "bob", 1)
			rec := e.loginFrom(c.second, "ann", adminPW)
			if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
				t.Fatalf("attempt after 10 failures: %d", rec.Code)
			}
		})
	}
}

// AC-2: a login as ann clears the failures against ann.
func TestLoginAC2LoginClearsOwnFailures(t *testing.T) {
	for _, c := range loginClients {
		t.Run(c.name, func(t *testing.T) {
			e := newAccessEnv(t, "")
			e.addUser(t, "ann", store.RoleAdmin, adminPW)
			wrongFrom(t, e, c.first, "ann", access.MaxFailures-1)
			if rec := e.loginFrom(c.second, "ann", adminPW); rec.Code != http.StatusSeeOther {
				t.Fatalf("login as ann: %d", rec.Code)
			}
			wrongFrom(t, e, c.second, "ann", access.MaxFailures-1)
		})
	}
}

// AC-3: 10 failures against a mix of accounts (existing, unknown,
// none) make the next attempt 429 with the 15 minute Retry-After.
func TestLoginAC3MixedAccounts(t *testing.T) {
	e := newAccessEnv(t, "")
	e.addUser(t, "ann", store.RoleAdmin, adminPW)
	remote := "198.51.100.8:4000"
	for i, name := range []string{"ann", "nobody", "", "ann", "ghost", "  ANN ", "", "nobody", "ann", "zed"} {
		if rec := e.loginFrom(remote, name, "not the password"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d against %q: %d", i+1, name, rec.Code)
		}
	}
	rec := e.loginFrom(remote, "ann", adminPW)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th attempt: %d", rec.Code)
	}
	if n, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || n < 14*60 || n > 15*60+1 {
		t.Fatalf("Retry-After %q", rec.Header().Get("Retry-After"))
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
func TestOIDCAC4SignInClearsOnlyTheSignedInUser(t *testing.T) {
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
}

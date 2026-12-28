package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/petroladkin/hookwitness/internal/access"
	"github.com/petroladkin/hookwitness/internal/store"
)

// radmReceivers are receivers of every shape: hosts, schemes, ports, paths,
// an IP literal, a custom Host, TLS settings and timeout. Only "has a
// receiver at all" may decide the restriction.
var radmReceivers = []string{
	`{"url":"https://receiver.test/in","timeout_ms":5000}`,
	`{"url":"http://other.example.org/hook"}`,
	`{"url":"http://203.0.113.7:8080/a/b/c"}`,
	`{"url":"https://[2001:db8::1]:8443/x","timeout_ms":1000}`,
	`{"url":"https://sink.example.net","keep_host":true,"on_failure":"default","timeout_ms":250}`,
	`{"url":"https://127.0.0.1:9443/tls","insecure_tls":true,"timeout_ms":60000}`,
	`{"url":"http://localhost/"}`,
}

func radmBodyFor(fwd string) string {
	return `{"default":{"status":202},"forward":` + fwd + `,
	"rules":[{"when":{"kind":"every","n":3},"do":"reply","reply":{"status":503},"forward":true}]}`
}

// radmEnv is login on: an admin (ann) and a user (bob, by session and token).
type radmEnv struct {
	usersEnv
	ann, bob, bobTok context.Context
	fwd              string // the receiver the endpoints with one get
}

func newRadmEnv(t *testing.T) radmEnv {
	t.Helper()
	e := newUsersEnv(t)
	// The server's default retention, which a retention change prunes against.
	e.h.o.Keep = store.Keep{Normal: 1000, Anomalies: 1000}
	e.do("POST", "/users", `{"name":"ann","role":"admin","password":"admin-password-1234"}`)
	ann := e.as(t, "ann", access.ViaSession)
	e.call(ann, "POST", "/users", `{"name":"bob","password":"user-password-5678"}`)
	return radmEnv{e, ann, e.as(t, "bob", access.ViaSession), e.as(t, "bob", access.ViaToken), radmReceivers[0]}
}

// mk makes an endpoint as the admin, with a secret, and a receiver if asked.
func (e radmEnv) mk(t *testing.T, path string, receiver bool) int64 {
	t.Helper()
	rec := e.call(e.ann, "POST", "/endpoints", `{"path":"`+path+`"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create %s: %d %s", path, rec.Code, rec.Body)
	}
	id := decodeAs[endpointJSON](t, rec).ID
	if rec := e.call(e.ann, "PUT", fmt.Sprintf("/endpoints/%d/secrets/GH", id), `{"kind":"key","value":"gh_test"}`); rec.Code >= 300 {
		t.Fatalf("secret: %d %s", rec.Code, rec.Body)
	}
	if receiver {
		rec := e.call(e.ann, "PUT", fmt.Sprintf("/endpoints/%d/behaviour", id), radmBodyFor(e.fwd), "If-Match", e.tag(id))
		if rec.Code != 200 {
			t.Fatalf("receiver: %d %s", rec.Code, rec.Body)
		}
	}
	return id
}

func (e radmEnv) tag(id int64) string {
	return e.call(e.ann, "GET", fmt.Sprintf("/endpoints/%d/behaviour", id), "").Header().Get("ETag")
}

// radmOp is one operation that changes an endpoint's configuration.
type radmOp struct {
	name string
	do   func(e radmEnv, ctx context.Context, id int64, path string, receiver bool) *httptest.ResponseRecorder
}

func radmOps() []radmOp {
	ep := func(id int64, rest string) string { return fmt.Sprintf("/endpoints/%d%s", id, rest) }
	return []radmOp{
		{"put behaviour", func(e radmEnv, c context.Context, id int64, _ string, rcv bool) *httptest.ResponseRecorder {
			body := `{"default":{"status":204}}`
			if rcv { // the receiver as stored, the rest edited
				body = strings.Replace(radmBodyFor(e.fwd), `"status":202`, `"status":204`, 1)
			}
			return e.call(c, "PUT", ep(id, "/behaviour"), body, "If-Match", e.tag(id))
		}},
		{"forward switch of a rule", func(e radmEnv, c context.Context, id int64, _ string, rcv bool) *httptest.ResponseRecorder {
			body := `{"rules":[{"when":{"kind":"every","n":3},"do":"reply","reply":{"status":503}}]}`
			if rcv {
				body = strings.Replace(radmBodyFor(e.fwd), `"forward":true`, `"forward":false`, 1)
			}
			return e.call(c, "PUT", ep(id, "/behaviour"), body, "If-Match", e.tag(id))
		}},
		{"put secret", func(e radmEnv, c context.Context, id int64, _ string, _ bool) *httptest.ResponseRecorder {
			return e.call(c, "PUT", ep(id, "/secrets/GH"), `{"kind":"key","value":"known_key"}`)
		}},
		{"delete secret", func(e radmEnv, c context.Context, id int64, _ string, _ bool) *httptest.ResponseRecorder {
			return e.call(c, "DELETE", ep(id, "/secrets/GH"), "")
		}},
		{"patch path", func(e radmEnv, c context.Context, id int64, p string, _ bool) *httptest.ResponseRecorder {
			return e.call(c, "PATCH", ep(id, ""), `{"path":"`+p+`-moved"}`)
		}},
		{"patch retention", func(e radmEnv, c context.Context, id int64, _ string, _ bool) *httptest.ResponseRecorder {
			return e.call(c, "PATCH", ep(id, ""), `{"retention":{"normal":{"count":5}}}`)
		}},
		{"patch enabled", func(e radmEnv, c context.Context, id int64, _ string, _ bool) *httptest.ResponseRecorder {
			return e.call(c, "PATCH", ep(id, ""), `{"enabled":false}`)
		}},
		{"delete endpoint", func(e radmEnv, c context.Context, id int64, _ string, _ bool) *httptest.ResponseRecorder {
			return e.call(c, "DELETE", ep(id, ""), "")
		}},
		{"reset counter", func(e radmEnv, c context.Context, id int64, _ string, _ bool) *httptest.ResponseRecorder {
			return e.call(c, "POST", ep(id, "/reset-counter"), "{}")
		}},
		{"import replacing it", func(e radmEnv, c context.Context, id int64, p string, rcv bool) *httptest.ResponseRecorder {
			fwd := ""
			if rcv {
				fwd = `,"forward":` + e.fwd
			}
			return e.call(c, "POST", "/setup?on_conflict=replace",
				`{"hookwitness":2,"endpoints":[{"path":"`+p+`","default":{"status":204}`+fwd+`}]}`)
		}},
	}
}

// TestReceiverAdminOnlyAC1RouteMatrix is AC-1: login on, user x admin,
// receiver x none, for every route that changes the configuration.
func TestReceiverAdminOnlyAC1RouteMatrix(t *testing.T) {
	for _, op := range radmOps() {
		t.Run(op.name, func(t *testing.T) {
			e := newRadmEnv(t)
			// A user on an endpoint with any receiver: refused, by session and by token.
			for n, fwd := range radmReceivers {
				e.fwd = fwd
				for i, who := range []context.Context{e.bob, e.bobTok} {
					path := fmt.Sprintf("/rcv%d-%d", n, i)
					id := e.mk(t, path, true)
					before := e.stored(t, id).String()
					wantError(t, op.do(e, who, id, path, true), http.StatusForbidden, "receiver_admin_only", "")
					if _, _, _, err := e.st.EndpointByPath(context.Background(), path); err != nil {
						t.Fatalf("a refused %s changed the endpoint (%s): %v", op.name, fwd, err)
					}
					if e.stored(t, id).String() != before {
						t.Fatalf("a refused %s changed the behaviour (%s)", op.name, fwd)
					}
				}
				// The same by an admin: it goes through.
				path := fmt.Sprintf("/rcv-admin%d", n)
				id := e.mk(t, path, true)
				if rec := op.do(e, e.ann, id, path, true); rec.Code >= 300 {
					t.Fatalf("an admin (%s): %d %s", fwd, rec.Code, rec.Body)
				}
			}
			// A user on an endpoint without a receiver: unchanged.
			path := "/plain"
			id := e.mk(t, path, false)
			if rec := op.do(e, e.bob, id, path, false); rec.Code >= 300 {
				t.Fatalf("a user without a receiver: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// TestReceiverAdminOnlyAC1UserKeepsReading: a user keeps what does not change
// the configuration: reading, clearing requests, re-check; creating endpoints.
func TestReceiverAdminOnlyAC1UserKeepsReading(t *testing.T) {
	e := newRadmEnv(t)
	id := e.mk(t, "/rcv", true)
	for _, c := range []struct{ method, path, body string }{
		{"GET", fmt.Sprintf("/endpoints/%d", id), ""},
		{"GET", fmt.Sprintf("/endpoints/%d/behaviour", id), ""},
		{"GET", fmt.Sprintf("/endpoints/%d/requests", id), ""},
		{"GET", "/setup", ""},
		{"POST", fmt.Sprintf("/endpoints/%d/recheck", id), "{}"},
		{"DELETE", fmt.Sprintf("/endpoints/%d/requests", id), ""},
		{"POST", "/endpoints", `{"path":"/fresh"}`},
	} {
		if rec := e.call(e.bob, c.method, c.path, c.body); rec.Code >= 300 {
			t.Errorf("a user's %s %s: %d %s", c.method, c.path, rec.Code, rec.Body)
		}
	}
}

// TestReceiverAdminOnlyAC1ImportIsAllOrNone: an import of several endpoints,
// one of them replacing a receiving endpoint, is refused as a whole; a user's
// import that touches only plain endpoints goes through.
func TestReceiverAdminOnlyAC1ImportIsAllOrNone(t *testing.T) {
	e := newRadmEnv(t)
	e.mk(t, "/rcv", true)
	e.mk(t, "/plain", false)
	// Other receivers: a user's import replacing any of them is refused too.
	for n, fwd := range radmReceivers[1:] {
		e.fwd = fwd
		p := fmt.Sprintf("/rcvv%d", n)
		e.mk(t, p, true)
		wantError(t, e.call(e.bob, "POST", "/setup?on_conflict=replace",
			`{"hookwitness":2,"endpoints":[{"path":"`+p+`","default":{"status":200}}]}`), http.StatusForbidden, "receiver_admin_only", "")
	}
	file := `{"hookwitness":2,"endpoints":[{"path":"/brand-new","default":{"status":200}},` +
		`{"path":"/rcv","default":{"status":200}},{"path":"/plain","default":{"status":201}}]}`
	wantError(t, e.call(e.bob, "POST", "/setup?on_conflict=replace", file), http.StatusForbidden, "receiver_admin_only", "")
	if _, _, _, err := e.st.EndpointByPath(context.Background(), "/brand-new"); err != store.ErrNotFound {
		t.Fatal("a refused import created an endpoint")
	}
	// Re-importing the receiving endpoint as stored changes nothing, and is still refused.
	same := `{"hookwitness":2,"endpoints":[{"path":"/rcv","default":{"status":202},"forward":{"url":"https://receiver.test/in","timeout_ms":5000}}]}`
	wantError(t, e.call(e.bob, "POST", "/setup?on_conflict=replace", same), http.StatusForbidden, "receiver_admin_only", "")
	ok := `{"hookwitness":2,"endpoints":[{"path":"/brand-new","default":{"status":200}},{"path":"/plain","default":{"status":201}}]}`
	if rec := e.call(e.bob, "POST", "/setup?on_conflict=replace", ok); rec.Code >= 300 {
		t.Fatalf("a user's import of plain endpoints: %d %s", rec.Code, rec.Body)
	}
	if rec := e.call(e.ann, "POST", "/setup?on_conflict=replace", file); rec.Code >= 300 {
		t.Fatalf("an admin's import: %d %s", rec.Code, rec.Body)
	}
}

// TestReceiverAdminOnlyAC1LoginOff: with login off nothing changes: every
// operation works on an endpoint with a receiver.
func TestReceiverAdminOnlyAC1LoginOff(t *testing.T) {
	for _, op := range radmOps() {
		for n := range radmReceivers {
			t.Run(fmt.Sprintf("%s/%d", op.name, n), func(t *testing.T) {
				e := newEnv(t)
				ep := e.endpoint(t, "/rcv")
				e.do("PUT", fmt.Sprintf("/endpoints/%d/secrets/GH", ep.ID), `{"kind":"key","value":"gh_test"}`)
				_, tag := e.behaviour(t, ep.ID)
				if rec := e.putBehaviour(ep.ID, tag, radmBodyFor(radmReceivers[n%len(radmReceivers)])); rec.Code != 200 {
					t.Fatalf("receiver: %d %s", rec.Code, rec.Body)
				}
				re := radmEnv{usersEnv: usersEnv{env: e}, ann: context.Background(), bob: context.Background(), bobTok: context.Background(), fwd: radmReceivers[n%len(radmReceivers)]}
				if rec := op.do(re, context.Background(), ep.ID, "/rcv", true); rec.Code >= 300 {
					t.Fatalf("login off: %d %s", rec.Code, rec.Body)
				}
			})
		}
	}
}

// TestReceiverAdminOnlyAC1EveryChangingRouteClassified is AC-1: every route
// that is not a GET is either covered by the matrix above (by the name of its
// radmOps entry), or listed with the reason a user may use it on an endpoint
// with a receiver, or is not about an endpoint's configuration. A new route
// that changes an endpoint fails here until it is put in one of the three.
func TestReceiverAdminOnlyAC1EveryChangingRouteClassified(t *testing.T) {
	covered := map[string]string{
		"PATCH /endpoints/{id}":                 "patch path",
		"DELETE /endpoints/{id}":                "delete endpoint",
		"PUT /endpoints/{id}/behaviour":         "put behaviour",
		"PUT /endpoints/{id}/secrets/{name}":    "put secret",
		"DELETE /endpoints/{id}/secrets/{name}": "delete secret",
		"POST /endpoints/{id}/reset-counter":    "reset counter",
		"POST /setup":                           "import replacing it",
	}
	userMay := map[string]string{
		"POST /endpoints":                   "creates a new endpoint: it has no receiver",
		"POST /endpoints/{id}/recheck":      "re-check stores verdicts, not configuration",
		"POST /endpoints/{id}/schema-draft": "drafts a schema and stores nothing",
		"DELETE /endpoints/{id}/requests":   "clearing requests is not configuration (kept for users)",
		"PUT /requests/{id}/pin":            "a request's pin, not configuration",
		"DELETE /requests/{id}/pin":         "a request's pin, not configuration",
		"POST /requests/{id}/replays":       "admin only already, and it sends a request, changes no endpoint",
		"PATCH /unmatched":                  "the Unmatched register's retention: it has no receiver",
	}
	notEndpoint := func(p string) bool {
		return strings.HasPrefix(p, "/users") || strings.HasPrefix(p, "/me") || strings.HasPrefix(p, "/tokens")
	}
	ops := map[string]bool{}
	for _, op := range radmOps() {
		ops[op.name] = true
	}
	e := newEnv(t)
	for _, r := range e.h.routes() {
		if r.method == "GET" {
			continue
		}
		key := r.method + " " + r.path
		if name, ok := covered[key]; ok {
			if !ops[name] {
				t.Errorf("%s: no radmOps entry %q", key, name)
			}
			continue
		}
		if _, ok := userMay[key]; ok || notEndpoint(r.path) {
			continue
		}
		t.Errorf("%s changes something and is neither in the receiver matrix nor listed as allowed for a user", key)
	}
	for key := range covered {
		found := false
		for _, r := range e.h.routes() {
			found = found || r.method+" "+r.path == key
		}
		if !found {
			t.Errorf("the matrix names %s, which is no route", key)
		}
	}
}

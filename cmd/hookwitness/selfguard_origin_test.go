package main

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// serve gives the guard its -public-url and -admin-url: a receiver at them is
// refused at save as one at a listener's address.
func TestForwardSelfGuardExternalAddresses(t *testing.T) {
	g := startGuard(t, "-admin-addr", "127.0.0.1:0", "-public-url", "https://hooks.example.com", "-admin-url", "https://hooks-admin.example.com")
	busy, live := g.endpoint("/busy"), g.endpoint("/live")
	g.endpoint("/mock")
	if code, out := g.putBehaviour(busy, `{"forward":{"url":"https://receiver.example.com/in"}}`); code != 200 {
		t.Fatal(code, out)
	}
	for _, target := range []string{"https://hooks.example.com/busy", "https://hooks.example.com/live", "https://hooks.example.com/admin/", "https://hooks-admin.example.com/"} {
		if code, out := g.putBehaviour(live, `{"forward":{"url":"`+target+`"}}`); code != http.StatusUnprocessableEntity || !reasonNamesWhy(out) {
			t.Errorf("%s: %d %s, want 422 with a reason", target, code, out)
		}
	}
	if f := g.config("/live").Forward; f != nil {
		t.Errorf("a refused receiver is stored: %+v", f)
	}
	if code, out := g.putBehaviour(live, `{"forward":{"url":"https://hooks.example.com/mock"}}`); code != 200 {
		t.Errorf("an endpoint without a receiver: %d %s", code, out)
	}
}

// The tests' resolver takes names under .test only, and serve says when it
// is in use.
func TestTestResolverOnlyTestNames(t *testing.T) {
	if r := testResolver(""); r != nil {
		t.Errorf("unset: %v", r)
	}
	if r := testResolver("api.example.com=127.0.0.1, test=127.0.0.1, latest=127.0.0.1"); r != nil {
		t.Errorf("names outside .test are taken: %v", r)
	}
	m, _ := testResolver("api.example.com=127.0.0.1,Receiver.TEST.=127.0.0.1").(mapResolver)
	if len(m) != 1 || len(m["receiver.test"]) != 1 {
		t.Errorf("resolver: %v", m)
	}
	const warning = "tests only: forwards resolve names under .test"
	for spec, want := range map[string]bool{"": false, "api.example.com=127.0.0.1": false, "receiver.test=127.0.0.1": true} {
		_, log, stop, _ := serveWith(t, filepath.Join(t.TempDir(), "hw.db"), map[string]string{testResolveEnv: spec})
		if got := strings.Contains(log.String(), warning); got != want {
			t.Errorf("%q: warned %v, want %v", spec, got, want)
		}
		stop()
	}
}

// At forward time the external address counts too: an endpoint renamed to the
// path its own receiver names is a loop through the server's proxy.
func TestForwardSelfGuardRenamedIntoALoop(t *testing.T) {
	g := startGuard(t, "-public-url", "http://127.0.0.2:9")
	id := g.endpoint("/a")
	if code, out := g.putBehaviour(id, `{"forward":{"url":"http://127.0.0.2:9/b","on_failure":"default"}}`); code != 200 {
		t.Fatal(code, out)
	}
	if code, _, out := g.do("PATCH", fmt.Sprintf("%s/endpoints/%d", g.api, id), `{"path":"/b"}`); code != 200 {
		t.Fatal(code, out)
	}
	if code, _, out := g.do("POST", "http://"+g.catch+"/b", `{}`); code != http.StatusLoopDetected {
		t.Errorf("%d %s, want 508", code, out)
	}
	if _, kind, line, found := g.lastForward(id); !found || kind != "loop" || line != "" {
		t.Errorf("exchange found=%v kind=%q line=%q", found, kind, line)
	}
}

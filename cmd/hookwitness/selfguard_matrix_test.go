package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petroladkin/hookwitness/internal/emulate"
)

// Hardening of the loop guard's tests: many receiving paths, more spellings
// of the listener, a name resolved to the listener through a seam, and a
// replay checked end to end. No DNS anywhere.

func listens(network, addr string) bool {
	ln, err := net.Listen(network, addr)
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// ownHosts are the hosts that reach a listener: always the loopback names;
// with a wildcard listener, 0.0.0.0 and the machine's own non-loopback
// address too.
func ownHosts(wildcard bool) []string {
	hosts := []string{"127.0.0.1", "localhost", "LOCALHOST", "Localhost", "localhost."}
	if listens("tcp6", "[::1]:0") {
		hosts = append(hosts, "[::1]")
	}
	if wildcard {
		hosts = append(hosts, "0.0.0.0")
		if ifs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range ifs {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
					hosts = append(hosts, ipn.IP.String())
					break
				}
			}
		}
	}
	return hosts
}

// generatedPaths are receiving endpoints' paths: a fixed table of shapes and
// random ones, so a guard that knows only /a, /b or /other fails.
func generatedPaths(seed int64, n int) []string {
	paths := []string{"/other", "/x", "/hooks/stripe", "/a/b/c", "/with-dash", "/with_underscore", "/UPPER", "/dot.ted", "/trail/", "/n/1/2/3", "/administrator", "/adm", "/live2", "/mock2"}
	r := rand.New(rand.NewSource(seed))
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789-_"
	for len(paths) < n {
		var b strings.Builder
		for s, segs := 0, 1+r.Intn(3); s < segs; s++ {
			b.WriteByte('/')
			for i, l := 0, 1+r.Intn(8); i < l; i++ {
				b.WriteByte(letters[r.Intn(len(letters))])
			}
		}
		paths = append(paths, b.String())
	}
	return paths
}

// reasonNamesWhy: the refusal carries a message that speaks of the receiver
// and of why (a loop, the admin, the endpoint itself, this server).
func reasonNamesWhy(out string) bool {
	l := strings.ToLower(out)
	return strings.Contains(l, `"message"`) && (strings.Contains(l, "receiver") || strings.Contains(l, "forward")) &&
		(strings.Contains(l, "loop") || strings.Contains(l, "admin") || strings.Contains(l, "itself") || strings.Contains(l, "this server"))
}

// AC-1: a receiver at any endpoint that has a receiver, whatever its path and
// however the listener is spelled, is refused with a reason that names why;
// an endpoint without a receiver is still a good target.
func TestForwardSelfGuardAC1ManyPathsAndSpellings(t *testing.T) {
	for _, mode := range []struct {
		name     string
		args     []string
		wildcard bool
	}{
		{"loopback", nil, false},
		{"wildcard", []string{"-addr", ":0"}, true},
		{"wildcard with admin-addr", []string{"-addr", ":0", "-admin-addr", ":0"}, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			g := startGuard(t, mode.args...)
			p := port(g.catch)
			ext, _ := countingReceiver(t)
			hosts := ownHosts(mode.wildcard)
			for i, path := range generatedPaths(85, 40) {
				id := g.endpoint(path)
				if code, out := g.putBehaviour(id, `{"forward":{"url":"http://`+ext+`/in"}}`); code != 200 {
					t.Fatalf("receiver of %s: %d %s", path, code, out)
				}
				srcPath := fmt.Sprintf("/src%d", i)
				src := g.endpoint(srcPath)
				target := "http://" + hosts[i%len(hosts)] + ":" + p + path
				code, out := g.putBehaviour(src, `{"forward":{"url":"`+target+`"}}`)
				if code != http.StatusUnprocessableEntity || !reasonNamesWhy(out) {
					t.Errorf("%s: %d %s, want 422 with a reason naming the loop", target, code, out)
				}
				if g.config(srcPath).Forward != nil {
					t.Errorf("%s stored", target)
				}
				// The endpoint itself.
				itself := "http://" + hosts[(i+1)%len(hosts)] + ":" + p + path
				if code, out := g.putBehaviour(id, `{"forward":{"url":"`+itself+`"}}`); code != http.StatusUnprocessableEntity {
					t.Errorf("%s -> itself %s: %d %s", path, itself, code, out)
				}
				if f := g.config(path).Forward; f == nil || !strings.Contains(f.URL, ext) {
					t.Errorf("%s's receiver changed: %+v", path, f)
				}
			}
			// The admin prefix (or the admin's own listener), in every spelling.
			live := g.endpoint("/live")
			adminPort := p
			if g.admin != "" {
				adminPort = port(g.admin)
			}
			for _, h := range hosts {
				for _, ap := range []string{"/admin", "/admin/", "/admin/api/v1/endpoints", "/admin/mcp"} {
					target := "http://" + h + ":" + adminPort + ap
					if code, out := g.putBehaviour(live, `{"forward":{"url":"`+target+`"}}`); code != http.StatusUnprocessableEntity {
						t.Errorf("%s: %d %s", target, code, out)
					}
				}
			}
			// /live -> /mock saves in every spelling (the mock has no receiver).
			g.endpoint("/mock")
			for i, h := range hosts {
				// The target policy always refuses the unspecified address.
				if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil && ip.IsUnspecified() {
					continue
				}
				src := g.endpoint(fmt.Sprintf("/pos%d", i))
				if code, out := g.putBehaviour(src, `{"forward":{"url":"http://`+h+`:`+p+`/mock"}}`); code != 200 {
					t.Errorf("-> /mock via %s: %d %s", h, code, out)
				}
			}
			// A port that is not a listener's is another server, whatever the path.
			other := g.endpoint("/elsewhere")
			for _, target := range []string{"http://127.0.0.1:80/admin/", "http://127.0.0.1/admin/", "http://localhost:81/live"} {
				if p == "80" || p == "81" {
					continue
				}
				if code, out := g.putBehaviour(other, `{"forward":{"url":"`+target+`"}}`); code != 200 {
					t.Errorf("%s is not this server: %d %s", target, code, out)
				}
			}
		})
	}
}

// AC-1: a listener on ::1 is this server at [::1] and by name.
func TestForwardSelfGuardAC1IPv6Listener(t *testing.T) {
	if !listens("tcp6", "[::1]:0") {
		t.Skip("no IPv6 loopback")
	}
	g := startGuard(t, "-addr", "[::1]:0", "-admin-addr", "[::1]:0")
	ext, _ := countingReceiver(t)
	a := g.endpoint("/a")
	if code, out := g.putBehaviour(a, `{"forward":{"url":"http://`+ext+`/in"}}`); code != 200 {
		t.Fatal(code, out)
	}
	live := g.endpoint("/live")
	for _, target := range []string{"http://" + g.catch + "/a", "http://localhost:" + port(g.catch) + "/a", "http://" + g.catch + "/admin/", "http://" + g.admin + "/", "http://localhost:" + port(g.admin) + "/anything"} {
		if code, out := g.putBehaviour(live, `{"forward":{"url":"`+target+`"}}`); code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s", target, code, out)
		}
	}
	g.endpoint("/mock")
	if code, out := g.putBehaviour(live, `{"forward":{"url":"http://`+g.catch+`/mock"}}`); code != 200 {
		t.Errorf("/live -> /mock: %d %s", code, out)
	}
}

// AC-2: stored forwards (saved before the guard) to many endpoints with a
// receiver and to the admin, in many spellings of the dialled address, are
// answered 508 loop and nothing reaches the receiver behind them.
func TestForwardSelfGuardAC2ManyPathsAndSpellingsAtForwardTime(t *testing.T) {
	g := startGuard(t, "-addr", ":0", "-admin-addr", ":0")
	ext, conns := countingReceiver(t)
	p, ap := port(g.catch), port(g.admin)
	hosts := ownHosts(true)
	n := 0
	for i, path := range generatedPaths(8502, 24) {
		g.endpoint(path)
		g.setStored(path, emulate.Config{Default: emulate.Reply{Status: 200}, Forward: &emulate.Forward{URL: "http://" + ext + "/in"}})
		h := hosts[i%len(hosts)]
		for _, target := range []string{"http://" + h + ":" + p + path, "http://" + h + ":" + ap + "/"} {
			for _, onFailure := range []string{"", emulate.OnFailureDefault} {
				n++
				src := fmt.Sprintf("/fsrc%d", n)
				id := g.endpoint(src)
				g.setStored(src, emulate.Config{Default: emulate.Reply{Status: 200, Body: "default"}, Forward: &emulate.Forward{URL: target, OnFailure: onFailure}})
				code, _, body := g.do("POST", "http://127.0.0.1:"+p+src, `{"x":1}`)
				if code != http.StatusLoopDetected {
					t.Errorf("%s (on_failure %q): %d %q, want 508", target, onFailure, code, body)
				}
				if status, kind, line, found := g.lastForward(id); !found || kind != "loop" || status != 0 || line != "" {
					t.Errorf("%s: exchange found=%v status=%d kind=%q line=%q", target, found, status, kind, line)
				}
			}
		}
	}
	if c := conns.Load(); c != 0 {
		t.Errorf("a receiver behind a refused forward saw %d connections", c)
	}
}

// AC-2, the resolver seam. No hook exists in the production code, so this
// test needs one and reaches it through the environment of serve (a separate
// test, so a missing hook fails only this test and never the build):
//
//	HOOKWITNESS_TEST_RESOLVE=name=address[,name=address...]
//
// The dialled address is what counts: receiver.example.test resolves to the
// process's own listener, so a forward to it at the admin or at an endpoint
// with a receiver is a loop (508, kind loop) although nothing in the URL
// says so; a forward to a name that resolves to an endpoint without a
// receiver still goes through. Without the seam the name does not resolve
// and the control request fails for the missing behaviour.
func TestForwardSelfGuardAC2NameResolvedToOwnListener(t *testing.T) {
	ext, conns := countingReceiver(t)
	env := map[string]string{"HOOKWITNESS_TEST_RESOLVE": "receiver.example.test=127.0.0.1"}
	db := filepath.Join(t.TempDir(), "hw.db")
	start, _, _, code := serveWith(t, db, env, "-addr", "127.0.0.1:0", "-admin-addr", "127.0.0.1:0")
	if code != 0 {
		t.Fatalf("serve exited %d", code)
	}
	g := &guardServer{t: t, db: db}
	g.catch, _ = start["addr"].(string)
	g.admin, _ = start["admin_addr"].(string)
	g.api, _ = start["api"].(string)
	g.ui = strings.TrimSuffix(start["ui"].(string), "/")
	p, ap := port(g.catch), port(g.admin)

	g.endpoint("/victim")
	g.setStored("/victim", emulate.Config{Default: emulate.Reply{Status: 200}, Forward: &emulate.Forward{URL: "http://" + ext + "/in"}})
	g.endpoint("/mock")
	g.setStored("/mock", emulate.Config{Default: emulate.Reply{Status: 207, Body: "mocked"}})

	// The control: the seam works and the name reaches the listener.
	g.endpoint("/live")
	g.setStored("/live", emulate.Config{Default: emulate.Reply{Status: 200}, Forward: &emulate.Forward{URL: "http://receiver.example.test:" + p + "/mock"}})
	if c, _, body := g.do("POST", "http://127.0.0.1:"+p+"/live", `{}`); c != 207 || body != "mocked" {
		t.Fatalf("/live -> /mock through the resolved name: %d %q (the seam must resolve receiver.example.test to 127.0.0.1)", c, body)
	}

	for i, target := range []string{
		"http://receiver.example.test:" + ap + "/",
		"http://receiver.example.test:" + ap + "/admin/api/v1/endpoints",
		"http://receiver.example.test:" + p + "/admin/",
		"http://receiver.example.test:" + p + "/victim",
		"http://RECEIVER.example.test.:" + p + "/victim",
	} {
		for j, onFailure := range []string{"", emulate.OnFailureDefault} {
			src := fmt.Sprintf("/named%d_%d", i, j)
			id := g.endpoint(src)
			g.setStored(src, emulate.Config{Default: emulate.Reply{Status: 200}, Forward: &emulate.Forward{URL: target, OnFailure: onFailure}})
			code, _, body := g.do("POST", "http://127.0.0.1:"+p+src, `{"path":"/pwned"}`)
			if code != http.StatusLoopDetected {
				t.Errorf("%s (on_failure %q): %d %q, want 508", target, onFailure, code, body)
			}
			if status, kind, line, found := g.lastForward(id); !found || kind != "loop" || status != 0 || line != "" {
				t.Errorf("%s: exchange found=%v status=%d kind=%q line=%q, want kind loop, nothing sent", target, found, status, kind, line)
			}
		}
	}
	if g.hasEndpoint("/pwned") {
		t.Error("a forward reached the admin API")
	}
	if c := conns.Load(); c != 0 {
		t.Errorf("the receiver behind /victim saw %d connections", c)
	}
	id, _, _, err := g.open().EndpointByPath(context.Background(), "/victim")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, list := g.do("GET", fmt.Sprintf("%s/endpoints/%d/requests", g.api, id), ""); strings.Contains(list, `"id"`) {
		t.Errorf("/victim recorded requests: %s", list)
	}
}

// AC-3: a replay to an endpoint of the same server, end to end: the answer
// is recorded with its status and body, the target got the exact bytes, the
// replay record is kept and readable. A guard that refuses or alters it
// fails here.
func TestForwardSelfGuardAC3ReplayToOwnEndpointEndToEnd(t *testing.T) {
	for _, mode := range []struct {
		name string
		args []string
	}{{"shared", nil}, {"admin-addr", []string{"-admin-addr", "127.0.0.1:0"}}, {"wildcard", []string{"-addr", ":0"}}} {
		t.Run(mode.name, func(t *testing.T) {
			g := startGuard(t, mode.args...)
			p := port(g.catch)
			src, dst := g.endpoint("/src"), g.endpoint("/dst")
			if code, out := g.putBehaviour(dst, `{"default":{"status":207,"body":"replayed here"}}`); code != 200 {
				t.Fatal(code, out)
			}
			payload := "{\"n\":1,\"bytes\":\"é end\"}"
			if code, _, _ := g.do("POST", "http://127.0.0.1:"+p+"/src?k=v", payload, "Content-Type", "application/vnd.test+json"); code != 200 {
				t.Fatalf("delivery: %d", code)
			}
			_, _, list := g.do("GET", fmt.Sprintf("%s/endpoints/%d/requests", g.api, src), "")
			var l struct{ Requests []struct{ ID int64 } }
			if json.Unmarshal([]byte(list), &l); len(l.Requests) != 1 {
				t.Fatalf("requests: %s", list)
			}
			rid := l.Requests[0].ID
			for n, target := range []string{"http://127.0.0.1:" + p + "/dst", "http://localhost:" + p + "/dst"} {
				code, _, out := g.do("POST", fmt.Sprintf("%s/requests/%d/replays", g.api, rid), `{"url":"`+target+`"}`)
				var rp struct {
					ID       int64
					Status   int
					BodyText *string `json:"body_text"`
					Error    *struct{ Kind string }
				}
				json.Unmarshal([]byte(out), &rp)
				if code != 201 || rp.Status != 207 || rp.BodyText == nil || *rp.BodyText != "replayed here" || rp.Error != nil || rp.ID == 0 {
					t.Fatalf("replay to %s: %d %s", target, code, out)
				}
				// The target recorded exactly the bytes sent, once per replay.
				_, _, got := g.do("GET", fmt.Sprintf("%s/endpoints/%d/requests", g.api, dst), "")
				var gl struct{ Requests []struct{ ID int64 } }
				json.Unmarshal([]byte(got), &gl)
				if len(gl.Requests) != n+1 || !strings.Contains(got, `"/dst"`) {
					t.Fatalf("/dst recorded %d requests after replay %d: %s", len(gl.Requests), n+1, got)
				}
				if c, _, body := g.do("GET", fmt.Sprintf("%s/requests/%d/body", g.api, gl.Requests[0].ID), ""); c != 200 || body != payload {
					t.Errorf("/dst got body %q (%d), want %q", body, c, payload)
				}
				// The replay record is kept with the original.
				if c, _, one := g.do("GET", fmt.Sprintf("%s/replays/%d", g.api, rp.ID), ""); c != 200 || !strings.Contains(one, "replayed here") && !strings.Contains(one, "207") {
					t.Errorf("replay %d not readable: %d %s", rp.ID, c, one)
				}
				if _, _, rl := g.do("GET", fmt.Sprintf("%s/requests/%d/replays", g.api, rid), ""); strings.Count(rl, target) < 1 {
					t.Errorf("replays of the request do not list %s: %s", target, rl)
				}
			}
		})
	}
}

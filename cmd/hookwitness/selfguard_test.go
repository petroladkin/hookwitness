package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/petroladkin/hookwitness/internal/emulate"
	"github.com/petroladkin/hookwitness/internal/store"
)

// These tests run the real server (serve) and reach it over loopback: the
// loop guard of a recorder's forwards, at save through every path and at
// forward time. No DNS: only IP literals and localhost.

type guardServer struct {
	t     *testing.T
	db    string
	catch string // host:port of the catch listener
	admin string // host:port of the admin's own listener, "" when shared
	api   string // the API base on the admin
	ui    string // the UI base (no trailing slash)
}

func startGuard(t *testing.T, args ...string) *guardServer {
	t.Helper()
	start, _, _ := startServe(t, append([]string{"-addr", "127.0.0.1:0"}, args...)...)
	g := &guardServer{t: t}
	g.db, _ = start["db"].(string)
	g.catch, _ = start["addr"].(string)
	g.admin, _ = start["admin_addr"].(string)
	g.api, _ = start["api"].(string)
	g.ui = strings.TrimSuffix(start["ui"].(string), "/")
	return g
}

func (g *guardServer) do(method, u, body string, hdr ...string) (int, http.Header, string) {
	g.t.Helper()
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		g.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func (g *guardServer) endpoint(path string) int64 {
	g.t.Helper()
	code, _, body := g.do("POST", g.api+"/endpoints", `{"path":"`+path+`"}`)
	var ep struct{ ID int64 }
	if code != 201 || json.Unmarshal([]byte(body), &ep) != nil || ep.ID == 0 {
		g.t.Fatalf("create %s: %d %s", path, code, body)
	}
	return ep.ID
}

// putBehaviour replaces an endpoint's behaviour through the API.
func (g *guardServer) putBehaviour(id int64, body string) (int, string) {
	g.t.Helper()
	u := fmt.Sprintf("%s/endpoints/%d/behaviour", g.api, id)
	_, h, _ := g.do("GET", u, "")
	code, _, out := g.do("PUT", u, body, "If-Match", h.Get("ETag"))
	return code, out
}

func (g *guardServer) open() *store.Store {
	g.t.Helper()
	st, err := store.Open(context.Background(), g.db)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { st.Close() })
	return st
}

// config is the stored behaviour of an endpoint, read from the database.
func (g *guardServer) config(path string) emulate.Config {
	g.t.Helper()
	st := g.open()
	_, cfg, _, err := st.EndpointByPath(context.Background(), path)
	if err != nil {
		g.t.Fatalf("endpoint %s: %v", path, err)
	}
	c, err := emulate.Parse(cfg)
	if err != nil {
		g.t.Fatal(err)
	}
	return c
}

func (g *guardServer) hasEndpoint(path string) bool {
	g.t.Helper()
	_, _, _, err := g.open().EndpointByPath(context.Background(), path)
	return err == nil
}

// setStored writes a behaviour straight into the database, as one saved
// before the guard existed.
func (g *guardServer) setStored(path string, c emulate.Config) {
	g.t.Helper()
	st := g.open()
	id, _, _, err := st.EndpointByPath(context.Background(), path)
	if err != nil {
		g.t.Fatal(err)
	}
	if err := st.SetConfig(context.Background(), id, c.String()); err != nil {
		g.t.Fatal(err)
	}
}

func port(addr string) string { _, p, _ := net.SplitHostPort(addr); return p }

// spellings of a listener's address a sender could write.
func spellings(addr string) []string {
	return []string{addr, "localhost:" + port(addr)}
}

// countingReceiver is a listener that counts the connections it gets.
func countingReceiver(t *testing.T) (addr string, conns *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conns = new(atomic.Int64)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				c.Read(buf)
				io.WriteString(c, "HTTP/1.1 204 No Content\r\n\r\n")
			}()
		}
	}()
	return ln.Addr().String(), conns
}

// refusedTargets are receivers that must not save: the admin prefix on the
// catch listener, or anything on the admin's own listener.
func refusedTargets(g *guardServer) []string {
	var out []string
	hosts := spellings(g.catch)
	paths := []string{"/admin", "/admin/", "/admin/api/v1/endpoints", "/admin/e/1/behaviour"}
	if g.admin != "" {
		hosts = spellings(g.admin)
		paths = []string{"/", "/admin/", "/admin/api/v1/endpoints", "/anything"}
	}
	for _, h := range hosts {
		for _, p := range paths {
			out = append(out, "http://"+h+p)
		}
	}
	return out
}

// AC-1: through the API, a receiver at the admin prefix, at the
// admin's own listener or at an endpoint that forwards (itself included) is
// refused with a reason and nothing is stored.
func TestForwardSelfGuardAC1APISaveRefused(t *testing.T) {
	for _, mode := range []struct {
		name string
		args []string
	}{{"shared", nil}, {"admin-addr", []string{"-admin-addr", "127.0.0.1:0"}}} {
		t.Run(mode.name, func(t *testing.T) {
			g := startGuard(t, mode.args...)
			live := g.endpoint("/live")
			for _, target := range refusedTargets(g) {
				code, out := g.putBehaviour(live, `{"forward":{"url":"`+target+`"}}`)
				if code != http.StatusUnprocessableEntity || !strings.Contains(out, `"message"`) {
					t.Errorf("%s: %d %s, want 422 with a reason", target, code, out)
				}
				if g.config("/live").Forward != nil {
					t.Errorf("%s stored", target)
				}
			}
			// An endpoint that has a receiver: another one, and itself.
			ext, _ := countingReceiver(t)
			a, b := g.endpoint("/a"), g.endpoint("/b")
			if code, out := g.putBehaviour(a, `{"forward":{"url":"http://`+ext+`/in"}}`); code != 200 {
				t.Fatalf("a receiver outside the server: %d %s", code, out)
			}
			for _, h := range spellings(g.catch) {
				if code, out := g.putBehaviour(b, `{"forward":{"url":"http://`+h+`/a"}}`); code != http.StatusUnprocessableEntity {
					t.Errorf("-> /a (has a receiver) via %s: %d %s", h, code, out)
				}
				if code, out := g.putBehaviour(b, `{"forward":{"url":"http://`+h+`/b"}}`); code != http.StatusUnprocessableEntity {
					t.Errorf("/b -> itself via %s: %d %s", h, code, out)
				}
			}
			if g.config("/b").Forward != nil {
				t.Errorf("/b stored a receiver: %+v", g.config("/b").Forward)
			}
			// A path under a similar name is an endpoint's, not the admin's.
			if code, out := g.putBehaviour(b, `{"forward":{"url":"http://`+g.catch+`/administrator"}}`); code != 200 {
				t.Errorf("/administrator is no admin path: %d %s", code, out)
			}
		})
	}
}

// AC-1 and AC-2: /live -> /mock saves and forwards: the sender
// gets the mock's own answer and /mock recorded the request.
func TestForwardSelfGuardAC1AC2LiveToMockStillForwards(t *testing.T) {
	g := startGuard(t)
	live, mock := g.endpoint("/live"), g.endpoint("/mock")
	if code, out := g.putBehaviour(mock, `{"default":{"status":207,"body":"mocked"}}`); code != 200 {
		t.Fatal(code, out)
	}
	if code, out := g.putBehaviour(live, `{"forward":{"url":"http://`+g.catch+`/mock"}}`); code != 200 {
		t.Fatalf("save /live -> /mock: %d %s", code, out)
	}
	if code, _, body := g.do("POST", "http://"+g.catch+"/live", `{"a":1}`); code != 207 || body != "mocked" {
		t.Fatalf("forwarded: %d %q", code, body)
	}
	if _, _, list := g.do("GET", fmt.Sprintf("%s/endpoints/%d/requests", g.api, mock), ""); !strings.Contains(list, `"/mock"`) {
		t.Fatalf("/mock did not record the request: %s", list)
	}
}

// AC-1 through the UI's receiver form.
func TestForwardSelfGuardAC1UISaveRefused(t *testing.T) {
	g := startGuard(t, "-admin-addr", "127.0.0.1:0")
	live := g.endpoint("/live")
	ext, _ := countingReceiver(t)
	a := g.endpoint("/a")
	if code, out := g.putBehaviour(a, `{"forward":{"url":"http://`+ext+`/in"}}`); code != 200 {
		t.Fatal(code, out)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	post := func(id int64, path, target string) (int, string) {
		_, raw, _, err := g.open().EndpointByPath(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"op": {"receiver"}, "url": {target}, "host": {"target"}, "timeout": {"5"}, "on_failure": {"gateway"},
			"v": {emulate.Version(raw)}}
		resp, err := client.PostForm(fmt.Sprintf("%s/e/%d/behaviour", g.ui, id), form)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, target := range []string{"http://" + g.admin + "/", "http://localhost:" + port(g.admin) + "/admin/e/1", "http://" + g.catch + "/a"} {
		code, page := post(live, "/live", target)
		if code != http.StatusUnprocessableEntity || !strings.Contains(page, "Not saved") {
			t.Errorf("%s: %d, want a refusal naming a reason", target, code)
		}
		if g.config("/live").Forward != nil {
			t.Errorf("%s stored", target)
		}
	}
	// Itself.
	if code, _ := post(a, "/a", "http://"+g.catch+"/a"); code != http.StatusUnprocessableEntity {
		t.Errorf("itself: %d", code)
	}
	if f := g.config("/a").Forward; f == nil || !strings.Contains(f.URL, ext) {
		t.Errorf("/a's receiver changed: %+v", f)
	}
	g.endpoint("/mock")
	if code, page := post(live, "/live", "http://"+g.catch+"/mock"); code != http.StatusSeeOther {
		t.Errorf("/live -> /mock: %d %.200s", code, page)
	}
}

func (g *guardServer) mcp() *sdk.ClientSession {
	g.t.Helper()
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "1"}, nil).Connect(context.Background(),
		&sdk.StreamableClientTransport{Endpoint: g.ui + "/mcp", MaxRetries: -1}, nil)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { cs.Close() })
	return cs
}

func callTool(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any) (bool, string) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*sdk.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return res.IsError, b.String()
}

// AC-1 through MCP's configure_endpoint.
func TestForwardSelfGuardAC1MCPSaveRefused(t *testing.T) {
	g := startGuard(t, "-admin-addr", "127.0.0.1:0")
	g.endpoint("/live")
	g.endpoint("/mock")
	cs := g.mcp()
	configure := func(path, target string) (bool, string) {
		return callTool(t, cs, "configure_endpoint", map[string]any{"endpoint": path, "forward": map[string]any{"url": target}})
	}
	for _, target := range []string{"http://" + g.admin + "/", "http://localhost:" + port(g.admin) + "/admin/api/v1/endpoints"} {
		if isErr, text := configure("/live", target); !isErr || strings.TrimSpace(text) == "" {
			t.Errorf("%s: error %v %q", target, isErr, text)
		}
		if g.config("/live").Forward != nil {
			t.Errorf("%s stored", target)
		}
	}
	if isErr, text := configure("/live", "http://"+g.catch+"/mock"); isErr {
		t.Errorf("/live -> /mock: %s", text)
	}
	// /live has a receiver now: a receiver at /live is refused.
	if isErr, _ := configure("/mock", "http://"+g.catch+"/live"); !isErr {
		t.Errorf("/mock -> /live (which forwards) saved")
	}
	if g.config("/mock").Forward != nil {
		t.Errorf("/mock stored a receiver")
	}
}

// setupJSON is a setup file of endpoints given as path and receiver URL.
func setupJSON(eps ...[2]string) string {
	var parts []string
	for _, e := range eps {
		f := ""
		if e[1] != "" {
			f = `,"forward":{"url":"` + e[1] + `"}`
		}
		parts = append(parts, `{"path":"`+e[0]+`","default":{"status":200}`+f+`}`)
	}
	return `{"hookwitness":2,"endpoints":[` + strings.Join(parts, ",") + `]}`
}

// AC-1 through the setup import (API, UI dialog, apply, MCP): all
// or none, with a reason.
func TestForwardSelfGuardAC1SetupImportRefused(t *testing.T) {
	g := startGuard(t, "-admin-addr", "127.0.0.1:0")
	ext, _ := countingReceiver(t)
	dir := t.TempDir()
	cs := g.mcp()
	for name, file := range map[string]string{
		"admin listener": setupJSON([2]string{"/ok", ""}, [2]string{"/x", "http://" + g.admin + "/"}),
		"admin prefix":   setupJSON([2]string{"/x", "http://localhost:" + port(g.admin) + "/admin/api/v1/endpoints"}),
		"itself":         setupJSON([2]string{"/x", "http://" + g.catch + "/x"}),
		"has a receiver": setupJSON([2]string{"/y", "http://" + ext + "/in"}, [2]string{"/x", "http://" + g.catch + "/y"}),
	} {
		code, _, out := g.do("POST", g.api+"/setup", file)
		if code < 400 || code >= 500 || !strings.Contains(out, `"message"`) {
			t.Errorf("API %s: %d %s", name, code, out)
		}
		if c, _, errOut := applyRun("-url", "http://"+g.admin, writeFile(t, dir, "s.json", file, 0o644)); c != 1 || strings.TrimSpace(errOut) == "" {
			t.Errorf("apply %s: %d %q", name, c, errOut)
		}
		form := url.Values{"op": {"import"}, "text": {file}, "path_0": {"/ok"}, "path_1": {"/x"}}
		if name != "admin listener" {
			form.Set("path_0", "/x")
			form.Set("path_1", "/x2")
		}
		resp, err := http.PostForm(g.ui+"/import", form)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("UI import %s: %d %.200s", name, resp.StatusCode, b)
		}
		var parsed map[string]any
		json.Unmarshal([]byte(file), &parsed)
		if isErr, _ := callTool(t, cs, "import_endpoints", map[string]any{"setup": parsed}); !isErr {
			t.Errorf("MCP import %s accepted", name)
		}
		for _, p := range []string{"/x", "/x2", "/y", "/ok"} {
			if g.hasEndpoint(p) {
				t.Errorf("%s: %s was created (all or none)", name, p)
			}
		}
	}
	// /live -> /mock imports.
	ok := setupJSON([2]string{"/mock", ""}, [2]string{"/live", "http://" + g.catch + "/mock"})
	if code, _, out := g.do("POST", g.api+"/setup", ok); code != 201 && code != 200 {
		t.Errorf("/live -> /mock import: %d %s", code, out)
	}
	if !g.hasEndpoint("/live") || g.config("/live").Forward == nil {
		t.Error("/live -> /mock not stored")
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return port(ln.Addr().String())
}

// AC-1 through serve -import and HOOKWITNESS_IMPORT: the start
// stops with an error line, nothing is stored.
func TestForwardSelfGuardAC1ServeImportRefused(t *testing.T) {
	for _, tc := range []struct {
		name     string
		separate bool
		file     func(c, a string) string
	}{
		{"admin prefix", false, func(c, a string) string {
			return setupJSON([2]string{"/x", "http://127.0.0.1:" + c + "/admin/api/v1/endpoints"})
		}},
		{"admin prefix by name", false, func(c, a string) string { return setupJSON([2]string{"/x", "http://localhost:" + c + "/admin/"}) }},
		{"admin listener", true, func(c, a string) string { return setupJSON([2]string{"/x", "http://127.0.0.1:" + a + "/"}) }},
		{"itself", false, func(c, a string) string { return setupJSON([2]string{"/x", "http://127.0.0.1:" + c + "/x"}) }},
		{"has a receiver", false, func(c, a string) string {
			return setupJSON([2]string{"/y", "http://127.0.0.1:1/in"}, [2]string{"/x", "http://127.0.0.1:" + c + "/y"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, a := freePort(t), freePort(t)
			dir := t.TempDir()
			db := filepath.Join(dir, "hw.db")
			f := writeFile(t, dir, "setup.json", tc.file(c, a), 0o644)
			args := []string{"-addr", "127.0.0.1:" + c}
			if tc.separate {
				args = append(args, "-admin-addr", "127.0.0.1:"+a)
			}
			for _, how := range []string{"flag", "env"} {
				var env map[string]string
				run := append([]string{}, args...)
				if how == "flag" {
					run = append(run, "-import", f)
				} else {
					env = map[string]string{"HOOKWITNESS_IMPORT": f}
				}
				_, log, _, code := serveWith(t, db, env, run...)
				if code != 1 || !strings.Contains(log.String(), `"level":"ERROR"`) {
					t.Errorf("%s: exit %d, want 1 with an error line; log: %s", how, code, log)
				}
			}
			if _, err := os.Stat(db); err == nil {
				if eps := endpointConfigs(t, db); len(eps) != 0 {
					t.Errorf("endpoints stored: %v", eps)
				}
			}
		})
	}
	t.Run("live to mock", func(t *testing.T) {
		c := freePort(t)
		dir := t.TempDir()
		db := filepath.Join(dir, "hw.db")
		f := writeFile(t, dir, "setup.json", setupJSON([2]string{"/mock", ""}, [2]string{"/live", "http://127.0.0.1:" + c + "/mock"}), 0o644)
		_, log, stop, code := serveWith(t, db, nil, "-addr", "127.0.0.1:"+c, "-import", f)
		if code != 0 {
			t.Fatalf("exit %d: %s", code, log)
		}
		stop()
		if eps := endpointConfigs(t, db); len(eps) != 2 {
			t.Fatalf("endpoints %v", eps)
		}
	})
}

// AC-1: a wildcard listener (:port) is this server too.
func TestForwardSelfGuardAC1WildcardListener(t *testing.T) {
	g := startGuard(t, "-addr", ":0")
	p := port(g.catch)
	live := g.endpoint("/live")
	for _, target := range []string{"http://127.0.0.1:" + p + "/admin/", "http://localhost:" + p + "/admin/api/v1/endpoints"} {
		if code, out := g.putBehaviour(live, `{"forward":{"url":"`+target+`"}}`); code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s", target, code, out)
		}
	}
}

// lastForward reads the exchange kept with the newest request of an endpoint.
func (g *guardServer) lastForward(id int64) (status int, errKind, line string, found bool) {
	g.t.Helper()
	_, _, list := g.do("GET", fmt.Sprintf("%s/endpoints/%d/requests", g.api, id), "")
	var l struct{ Requests []struct{ ID int64 } }
	json.Unmarshal([]byte(list), &l)
	if len(l.Requests) == 0 {
		return
	}
	code, _, out := g.do("GET", fmt.Sprintf("%s/requests/%d/forward", g.api, l.Requests[0].ID), "")
	if code != 200 {
		return
	}
	var f struct {
		Status int
		Line   string
		Error  *struct{ Kind string }
	}
	json.Unmarshal([]byte(out), &f)
	if f.Error != nil {
		errKind = f.Error.Kind
	}
	return f.Status, errKind, f.Line, true
}

// AC-2: a forward saved before the guard existed that dials this
// process's listener at the admin or at an endpoint with a receiver is
// refused before any byte is sent: 508, kind loop, with on_failure gateway
// and default, no slot held.
func TestForwardSelfGuardAC2RefusedAtForwardTime(t *testing.T) {
	g := startGuard(t, "-admin-addr", "127.0.0.1:0")
	ext, conns := countingReceiver(t)
	victim := g.endpoint("/victim")
	g.setStored("/victim", emulate.Config{Default: emulate.Reply{Status: 200}, Forward: &emulate.Forward{URL: "http://" + ext + "/in"}})

	targets := map[string]string{
		"admin api by ip":         "http://" + g.admin + "/admin/api/v1/endpoints",
		"admin api by name":       "http://localhost:" + port(g.admin) + "/admin/api/v1/endpoints",
		"admin root":              "http://" + g.admin + "/",
		"admin prefix on catch":   "http://" + g.catch + "/admin/",
		"endpoint with receiver":  "http://" + g.catch + "/victim",
		"endpoint with receiver2": "http://localhost:" + port(g.catch) + "/victim",
	}
	n := 0
	for name, target := range targets {
		for _, onFailure := range []string{"", emulate.OnFailureDefault} {
			n++
			path := fmt.Sprintf("/src%d", n)
			id := g.endpoint(path)
			g.setStored(path, emulate.Config{Default: emulate.Reply{Status: 200, Body: "default"}, Forward: &emulate.Forward{URL: target, OnFailure: onFailure}})
			code, _, body := g.do("POST", "http://"+g.catch+path, `{"path":"/pwned"}`)
			if code != http.StatusLoopDetected {
				t.Errorf("%s (on_failure %q): %d %q, want 508", name, onFailure, code, body)
			}
			status, kind, line, found := g.lastForward(id)
			if !found || kind != "loop" || status != 0 || line != "" {
				t.Errorf("%s (on_failure %q): exchange found=%v status=%d kind=%q line=%q, want kind loop and nothing sent", name, onFailure, found, status, kind, line)
			}
		}
	}
	if g.hasEndpoint("/pwned") {
		t.Error("a forwarded POST reached the admin API and created an endpoint")
	}
	if c := conns.Load(); c != 0 {
		t.Errorf("the receiver of the target endpoint saw %d connections", c)
	}
	if _, _, list := g.do("GET", fmt.Sprintf("%s/endpoints/%d/requests", g.api, victim), ""); strings.Contains(list, `"id"`) {
		t.Errorf("the victim endpoint recorded requests: %s", list)
	}
	// No slot is held past a refusal: more refusals than slots, all 508.
	g.endpoint("/many")
	g.setStored("/many", emulate.Config{Default: emulate.Reply{Status: 200}, Forward: &emulate.Forward{URL: "http://" + g.admin + "/"}})
	for i := 0; i < 80; i++ {
		if code, _, _ := g.do("POST", "http://"+g.catch+"/many", `{}`); code != http.StatusLoopDetected {
			t.Fatalf("refusal %d: %d, want 508 every time", i, code)
		}
	}
}

// AC-2: with the admin shared on the catch listener and a stored
// forward to its prefix, the same refusal; /live -> /mock still forwards.
func TestForwardSelfGuardAC2SharedListener(t *testing.T) {
	g := startGuard(t)
	g.endpoint("/src")
	g.setStored("/src", emulate.Config{Default: emulate.Reply{Status: 200}, Forward: &emulate.Forward{URL: "http://" + g.catch + "/admin/api/v1/endpoints"}})
	if code, _, body := g.do("POST", "http://"+g.catch+"/src", `{"path":"/pwned"}`); code != http.StatusLoopDetected || !strings.Contains(body, "loop") {
		t.Fatalf("%d %q, want 508 naming a loop", code, body)
	}
	if g.hasEndpoint("/pwned") {
		t.Error("an endpoint was created through the forward")
	}
	g.endpoint("/mock")
	g.endpoint("/live")
	g.setStored("/mock", emulate.Config{Default: emulate.Reply{Status: 207, Body: "mocked"}})
	g.setStored("/live", emulate.Config{Default: emulate.Reply{Status: 200}, Forward: &emulate.Forward{URL: "http://" + g.catch + "/mock"}})
	if code, _, body := g.do("POST", "http://"+g.catch+"/live", `{}`); code != 207 || body != "mocked" {
		t.Fatalf("/live -> /mock: %d %q", code, body)
	}
}

// AC-3: a replay to an endpoint of the same server works.
func TestForwardSelfGuardAC3ReplayToOwnEndpoint(t *testing.T) {
	g := startGuard(t, "-admin-addr", "127.0.0.1:0")
	src, dst := g.endpoint("/src"), g.endpoint("/dst")
	if code, out := g.putBehaviour(dst, `{"default":{"status":207,"body":"replayed here"}}`); code != 200 {
		t.Fatal(code, out)
	}
	if code, _, _ := g.do("POST", "http://"+g.catch+"/src", `{"n":1}`); code != 200 {
		t.Fatalf("delivery: %d", code)
	}
	_, _, list := g.do("GET", fmt.Sprintf("%s/endpoints/%d/requests", g.api, src), "")
	var l struct{ Requests []struct{ ID int64 } }
	if json.Unmarshal([]byte(list), &l); len(l.Requests) != 1 {
		t.Fatalf("requests: %s", list)
	}
	code, _, out := g.do("POST", fmt.Sprintf("%s/requests/%d/replays", g.api, l.Requests[0].ID), `{"url":"http://`+g.catch+`/dst"}`)
	var rp struct {
		Status   int
		BodyText *string `json:"body_text"`
		Error    *struct{ Kind string }
	}
	json.Unmarshal([]byte(out), &rp)
	if code != 201 || rp.Status != 207 || rp.BodyText == nil || *rp.BodyText != "replayed here" || rp.Error != nil {
		t.Fatalf("replay: %d %s", code, out)
	}
	if _, _, got := g.do("GET", fmt.Sprintf("%s/endpoints/%d/requests", g.api, dst), ""); !strings.Contains(got, `"/dst"`) {
		t.Fatalf("/dst did not record the replayed request: %s", got)
	}
}

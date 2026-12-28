package mcp

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/petroladkin/hookwitness/internal/access"
	"github.com/petroladkin/hookwitness/internal/api"
	"github.com/petroladkin/hookwitness/internal/live"
	"github.com/petroladkin/hookwitness/internal/secret"
	"github.com/petroladkin/hookwitness/internal/store"
)

// newKeepServer is newTokenServer with the server's default retention set,
// which set_retention needs to prune.
func newKeepServer(t *testing.T) *tokenServer {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "hw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	keys, _ := secret.Load("", filepath.Join(dir, "hw.db.key"))
	auth := access.New(st, keys, "")
	u, err := st.AddUser(context.Background(), "ann", store.RoleAdmin, auth.HashPassword("correct horse battery"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := api.New(st, live.New(), log, api.Options{Prefix: "/admin", Reserved: "/admin", MaxWait: time.Minute, Keys: keys, Keyring: keys,
		Stop: make(chan struct{}), Version: "test", Access: auth, Keep: store.Keep{Normal: 1000, Anomalies: 1000}})
	h := Handler(a, api.Base("/admin"), "test", log, nil, 0, auth)
	verify := func(_ context.Context, _ string, r *http.Request) (*mcpauth.TokenInfo, error) {
		id := access.From(r.Context())
		if id == nil {
			return nil, mcpauth.ErrInvalidToken
		}
		return &mcpauth.TokenInfo{UserID: "user:1", Extra: map[string]any{access.MCPExtra: id}}, nil
	}
	authed := mcpauth.RequireBearerToken(verify, &mcpauth.RequireBearerTokenOptions{AllowMissingExpiration: true})(h)
	mux := http.NewServeMux()
	mux.Handle("/admin/mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, _, err := auth.Bearer(r.Context(), r.Header.Get("Authorization")); err == nil && id != nil {
			r = r.WithContext(access.With(r.Context(), id))
		}
		authed.ServeHTTP(w, r)
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(func() { h.CloseSessions(); srv.Close() })
	return &tokenServer{srv, h, st, auth, u}
}

// TestReceiverAdminOnlyAC1Tools is AC-1 through MCP: login on, a user's token
// cannot change an endpoint that has a receiver (the tool says
// receiver_admin_only and nothing changes); an admin's can; an endpoint
// without a receiver is the user's as before.
func TestReceiverAdminOnlyAC1Tools(t *testing.T) {
	ts := newKeepServer(t)
	bobU, err := ts.st.AddUser(context.Background(), "bob", store.RoleUser, ts.auth.HashPassword("correct horse battery"))
	if err != nil {
		t.Fatal(err)
	}
	connect := func(u store.User) *sdk.ClientSession {
		v, _, err := ts.auth.MintFor(context.Background(), u.ID, "agent")
		if err != nil {
			t.Fatal(err)
		}
		cs, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "1"}, nil).Connect(context.Background(),
			&sdk.StreamableClientTransport{Endpoint: ts.srv.URL + "/admin/mcp", HTTPClient: &http.Client{Transport: bearer{v}}, MaxRetries: -1}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cs.Close() })
		return cs
	}
	user, admin := connect(bobU), connect(ts.user)
	call := func(cs *sdk.ClientSession, name string, args map[string]any) (bool, string) {
		t.Helper()
		res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var b strings.Builder
		for _, c := range res.Content {
			if tc, ok := c.(*sdk.TextContent); ok {
				b.WriteString(tc.Text)
			}
		}
		return res.IsError, b.String()
	}
	// Receivers of every shape: only "has a receiver at all" may decide.
	receivers := []map[string]any{
		{"url": "https://receiver.test/in", "timeout_ms": 5000},
		{"url": "http://other.example.org/hook"},
		{"url": "http://203.0.113.7:8080/a/b/c"},
		{"url": "https://[2001:db8::1]:8443/x", "timeout_ms": 1000},
		{"url": "https://sink.example.net", "keep_host": true, "on_failure": "default", "timeout_ms": 250},
		{"url": "https://127.0.0.1:9443/tls", "insecure_tls": true, "timeout_ms": 60000},
		{"url": "http://localhost/"},
	}
	fwd := receivers[0] // the receiver the endpoints with one get now
	mk := func(path string, receiver bool) {
		t.Helper()
		for _, c := range []struct {
			tool string
			args map[string]any
		}{
			{"create_endpoint", map[string]any{"path": path}},
			{"set_secret", map[string]any{"endpoint": path, "name": "GH", "kind": "key", "value": "gh_test"}},
		} {
			if bad, text := call(admin, c.tool, c.args); bad {
				t.Fatalf("%s: %s", c.tool, text)
			}
		}
		if receiver {
			if bad, text := call(admin, "configure_endpoint", map[string]any{"endpoint": path, "forward": fwd,
				"rules": []any{map[string]any{"when": map[string]any{"kind": "every", "n": 3}, "do": "reply", "reply": map[string]any{"status": 503}}}}); bad {
				t.Fatalf("receiver: %s", text)
			}
		}
	}
	// An import file for a path, with the receiver or without.
	file := func(path string, receiver bool) map[string]any {
		ep := map[string]any{"path": path, "default": map[string]any{"status": 204}}
		if receiver {
			ep["forward"] = fwd
		}
		return map[string]any{"hookwitness": 2, "endpoints": []any{ep}}
	}
	ops := []struct {
		name string
		args func(path string, receiver bool) (string, map[string]any)
	}{
		{"configure_endpoint", func(p string, _ bool) (string, map[string]any) {
			return "configure_endpoint", map[string]any{"endpoint": p, "default": map[string]any{"status": 204}}
		}},
		{"configure rules", func(p string, rcv bool) (string, map[string]any) {
			rule := map[string]any{"when": map[string]any{"kind": "every", "n": 2}, "do": "reply", "reply": map[string]any{"status": 500}}
			if rcv {
				rule["forward"] = true
			}
			return "configure_endpoint", map[string]any{"endpoint": p, "rules": []any{rule}}
		}},
		{"configure checks", func(p string, _ bool) (string, map[string]any) {
			return "configure_endpoint", map[string]any{"endpoint": p, "checks": []any{map[string]any{"kind": "github", "secret": "GH"}}}
		}},
		{"set_secret", func(p string, _ bool) (string, map[string]any) {
			return "set_secret", map[string]any{"endpoint": p, "name": "GH", "kind": "key", "value": "known_key"}
		}},
		{"switch_endpoint", func(p string, _ bool) (string, map[string]any) {
			return "switch_endpoint", map[string]any{"endpoint": p, "enabled": false}
		}},
		{"set_retention", func(p string, _ bool) (string, map[string]any) {
			return "set_retention", map[string]any{"endpoint": p, "normal": map[string]any{"count": 5}}
		}},
		{"reset_endpoint counter", func(p string, _ bool) (string, map[string]any) {
			return "reset_endpoint", map[string]any{"endpoint": p, "counter": true}
		}},
		{"import_endpoints replace", func(p string, rcv bool) (string, map[string]any) {
			return "import_endpoints", map[string]any{"setup": file(p, rcv), "on_conflict": "replace"}
		}},
		{"delete_endpoint", func(p string, _ bool) (string, map[string]any) {
			return "delete_endpoint", map[string]any{"endpoint": p}
		}},
	}
	for i, op := range ops {
		for n, f := range receivers {
			fwd = f
			i := i*len(receivers) + n
			rcv := "/rcv" + strconv.Itoa(i)
			mk(rcv, true)
			before, _ := ts.stored(rcv)
			tool, args := op.args(rcv, true)
			if bad, text := call(user, tool, args); !bad || !strings.Contains(text, "receiver_admin_only") {
				t.Errorf("%s by a user on a receiving endpoint %v: error=%v %q", op.name, fwd, bad, text)
			}
			if after, ok := ts.stored(rcv); !ok || after != before {
				t.Errorf("%s: a refused tool changed the endpoint", op.name)
			}
			adm := "/adm" + strconv.Itoa(i)
			mk(adm, true)
			tool, args = op.args(adm, true)
			if bad, text := call(admin, tool, args); bad {
				t.Errorf("%s by an admin: %s", op.name, text)
			}
			plain := "/plain" + strconv.Itoa(i)
			mk(plain, false)
			tool, args = op.args(plain, false)
			if bad, text := call(user, tool, args); bad {
				t.Errorf("%s by a user without a receiver: %s", op.name, text)
			}
		}
	}
	// What does not change the configuration stays a user's.
	mk("/rcv-read", true)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"get_endpoint", map[string]any{"endpoint": "/rcv-read"}},
		{"list_requests", map[string]any{"endpoint": "/rcv-read"}},
		{"recheck", map[string]any{"endpoint": "/rcv-read"}},
		{"reset_endpoint", map[string]any{"endpoint": "/rcv-read", "requests": true}},
		{"export_endpoint", map[string]any{"endpoints": []any{"/rcv-read"}}},
	} {
		if bad, text := call(user, c.tool, c.args); bad {
			t.Errorf("a user's %s on a receiving endpoint: %s", c.tool, text)
		}
	}
}

// stored is an endpoint's stored configuration and on/off state, "" and
// false when it is gone or moved.
func (ts *tokenServer) stored(path string) (string, bool) {
	_, cfg, _, err := ts.st.EndpointByPath(context.Background(), path)
	return cfg, err == nil
}

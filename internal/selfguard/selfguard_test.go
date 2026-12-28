package selfguard

import (
	"context"
	"testing"

	"github.com/petroladkin/hookwitness/internal/emulate"
)

// A receiver written with the server's external address is judged as one
// written with a listener's.
func TestCheckReceiverExternalOrigins(t *testing.T) {
	recv := &emulate.Forward{URL: "https://receiver.test/in"}
	pending := map[string]*emulate.Forward{"/busy": recv, "/mock": nil, "/live": nil}
	for _, c := range []struct {
		name, public, admin string
		separate            bool
		url                 string
		refused             bool
	}{
		{"an endpoint that forwards", "https://hooks.example.com", "", false, "https://hooks.example.com/busy", true},
		{"the default port written out", "https://hooks.example.com", "", false, "https://hooks.example.com:443/busy", true},
		{"another case, a trailing dot", "https://hooks.example.com", "", false, "https://HOOKS.example.com./busy", true},
		{"itself", "https://hooks.example.com", "", false, "https://hooks.example.com/live", true},
		{"an endpoint without a receiver", "https://hooks.example.com", "", false, "https://hooks.example.com/mock", false},
		{"the admin prefix", "https://hooks.example.com", "", false, "https://hooks.example.com/admin/mcp", true},
		{"a longer name than the prefix", "https://hooks.example.com", "", false, "https://hooks.example.com/administrator", false},
		{"another host", "https://hooks.example.com", "", false, "https://receiver.example.com/busy", false},
		{"another port", "https://hooks.example.com", "", false, "https://hooks.example.com:8443/busy", false},
		{"another scheme", "https://hooks.example.com", "", false, "http://hooks.example.com/busy", false},
		{"under the public URL's path", "https://example.com/in", "", false, "https://example.com/in/busy", true},
		{"the admin under it", "https://example.com/in", "", false, "https://example.com/in/admin/", true},
		{"beside the public URL's path", "https://example.com/in", "", false, "https://example.com/busy", false},
		{"a name that starts like it", "https://example.com/in", "", false, "https://example.com/inbox/busy", false},
		{"the admin's own address, any path", "https://hooks.example.com", "https://adm.example.com", true, "https://adm.example.com/x", true},
		{"the shared admin's address", "", "https://adm.example.com", false, "https://adm.example.com/admin/", true},
		{"an endpoint at the shared admin's address", "", "https://adm.example.com", false, "https://adm.example.com/mock", false},
		{"one origin, the admin beside the endpoints", "https://example.com", "https://example.com", true, "https://example.com/mock", false},
		{"no external address known", "", "", false, "https://hooks.example.com/busy", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := New(nil, "/admin", c.separate)
			g.Origins(c.public, c.admin)
			err := g.CheckReceiver(context.Background(), "/live", &emulate.Forward{URL: c.url}, pending)
			if (err != nil) != c.refused {
				t.Errorf("%s: %v, want refused %v", c.url, err, c.refused)
			}
		})
	}
}

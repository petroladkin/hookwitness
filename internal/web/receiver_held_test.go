package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/petroladkin/hookwitness/internal/access"
	"github.com/petroladkin/hookwitness/internal/emulate"
)

// heldBody runs then once, when the handler first reads the body.
type heldBody struct {
	io.Reader
	then func()
}

func (b *heldBody) Read(p []byte) (int, error) {
	if b.then != nil {
		b.then()
		b.then = nil
	}
	return b.Reader.Read(p)
}

// A user who sends a change's headers and holds its body until an admin has
// given the endpoint a receiver is refused like any other.
func TestReceiverLockSeesAReceiverSetWhileTheBodyIsHeld(t *testing.T) {
	const form, json = "application/x-www-form-urlencoded", "application/json"
	for _, c := range []struct{ name, method, path, kind, body string }{
		{"API on/off", "PATCH", "/admin/api/v1/endpoints/ID", json, `{"enabled":true}`},
		{"API path", "PATCH", "/admin/api/v1/endpoints/ID", json, `{"path":"/moved"}`},
		{"API retention", "PATCH", "/admin/api/v1/endpoints/ID", json, `{"retention":{"normal":{"count":5}}}`},
		{"API counter", "POST", "/admin/api/v1/endpoints/ID/reset-counter", json, `{}`},
		{"UI on/off", "POST", "/admin/e/ID/switch", form, "enabled=true"},
		{"UI retention", "POST", "/admin/e/ID/retention", form, "op=defaults"},
		{"UI counter", "POST", "/admin/e/ID/behaviour", form, "op=counter-reset"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRadmWeb(t)
			held := false
			body := &heldBody{strings.NewReader(c.body), func() {
				held = true
				cfg := emulate.Config{Default: emulate.Reply{Status: 200}, Forward: &emulate.Forward{URL: "https://receiver.test/in"}}
				if err := r.st.SetConfig(context.Background(), r.plain.ID, cfg.String()); err != nil {
					t.Error(err)
				}
			}}
			req := httptest.NewRequest(c.method, strings.Replace(c.path, "ID", r.plainID, 1), body)
			req.Host = "127.0.0.1:8080"
			req.Header.Set("Content-Type", c.kind)
			req.AddCookie(&http.Cookie{Name: access.CookieName, Value: r.bob})
			rec := httptest.NewRecorder()
			r.h.ServeHTTP(rec, req)
			if !held {
				t.Fatalf("the body was not read: %d %s", rec.Code, rec.Body)
			}
			if rec.Code != http.StatusForbidden {
				t.Errorf("%d %s, want 403", rec.Code, rec.Body)
			}
			if got, _ := r.st.Endpoint(context.Background(), r.plain.ID); got.Path != "/plain" {
				t.Errorf("moved to %s", got.Path)
			}
		})
	}
}

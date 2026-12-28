package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/petroladkin/hookwitness/internal/store"
)

// radmWeb is login on with an admin and a user, a receiving endpoint
// (/rcv) and a plain one (/plain).
type radmWeb struct {
	*accessEnv
	ann, bob       string
	rcv, plain     store.Endpoint
	rcvID, plainID string
}

// radmReceivers are receiver dialogs of every shape: hosts, schemes, ports,
// paths, an IP literal, the received Host, TLS and timeout. Only "has a
// receiver at all" may decide the restriction.
var radmReceivers = []url.Values{
	{"url": {"https://receiver.test/in"}, "timeout": {"5"}},
	{"url": {"http://other.example.org/hook"}},
	{"url": {"http://203.0.113.7:8080/a/b/c"}},
	{"url": {"https://[2001:db8::1]:8443/x"}, "timeout": {"1"}},
	{"url": {"https://sink.example.net"}, "host": {"received"}, "on_failure": {"default"}, "timeout": {"0.25"}},
	{"url": {"https://127.0.0.1:9443/tls"}, "insecure_tls": {"on"}, "timeout": {"60"}},
	{"url": {"http://localhost/"}},
}

func newRadmWeb(t *testing.T) radmWeb { return newRadmWebWith(t, radmReceivers[0]) }

func newRadmWebWith(t *testing.T, recv url.Values) radmWeb {
	t.Helper()
	e := newAccessEnv(t, "")
	e.addUser(t, "ann", "admin", "admin-password-1234")
	e.addUser(t, "bob", "user", "user-password-5678")
	r := radmWeb{accessEnv: e, ann: e.login(t, "ann", "admin-password-1234"), bob: e.login(t, "bob", "user-password-5678")}
	r.rcv, _ = e.st.CreateEndpoint(context.Background(), "/rcv")
	r.plain, _ = e.st.CreateEndpoint(context.Background(), "/plain")
	r.rcvID, r.plainID = id(r.rcv.ID), id(r.plain.ID)
	set := url.Values{"op": {"receiver"}, "v": {r.version(r.rcv.ID)}}
	for k, v := range recv {
		set[k] = v
	}
	if rec := e.form("/admin/e/"+r.rcvID+"/behaviour", r.ann, set); rec.Code != http.StatusSeeOther {
		t.Fatalf("set the receiver: %d", rec.Code)
	}
	return r
}

func (r radmWeb) version(id int64) string {
	got, _ := r.st.Endpoint(context.Background(), id)
	return configVersion(got.Config)
}

func (r radmWeb) config(id int64) string {
	got, _ := r.st.Endpoint(context.Background(), id)
	return got.Config
}

// radmUI is one form post that changes an endpoint's configuration.
type radmUIOp struct {
	name   string
	target func(reg string) string
	form   func(r radmWeb, epID int64) url.Values
}

func radmUIOps() []radmUIOp {
	beh := func(reg string) string { return "/admin/e/" + reg + "/behaviour" }
	return []radmUIOp{
		{"default reply", beh, func(r radmWeb, ep int64) url.Values {
			return url.Values{"op": {"default"}, "status": {"204"}, "v": {r.version(ep)}}
		}},
		{"variable", beh, func(r radmWeb, ep int64) url.Values {
			return url.Values{"op": {"var-save"}, "i": {"new"}, "name": {"TOKEN"}, "value": {"x"}, "v": {r.version(ep)}}
		}},
		{"reset counter", beh, func(r radmWeb, ep int64) url.Values { return url.Values{"op": {"counter-reset"}} }},
		{"switch", func(reg string) string { return "/admin/e/" + reg + "/switch" }, func(r radmWeb, ep int64) url.Values {
			return url.Values{"enabled": {"false"}}
		}},
		{"retention", func(reg string) string { return "/admin/e/" + reg + "/retention" }, func(r radmWeb, ep int64) url.Values {
			return url.Values{"op": {"defaults"}}
		}},
		{"delete", func(reg string) string { return "/admin/e/" + reg + "/delete" }, func(r radmWeb, ep int64) url.Values { return url.Values{} }},
	}
}

// TestReceiverAdminOnlyAC1UIPosts is AC-1 for the UI's forms: a user's change
// of an endpoint with a receiver is refused (403, nothing changed); an admin's
// goes through; an endpoint without a receiver is unchanged for a user.
func TestReceiverAdminOnlyAC1UIPosts(t *testing.T) {
	for _, op := range radmUIOps() {
		for n, recv := range radmReceivers {
			t.Run(fmt.Sprintf("%s/%d", op.name, n), func(t *testing.T) {
				r := newRadmWebWith(t, recv)
				before := r.config(r.rcv.ID)
				rec := r.form(op.target(r.rcvID), r.bob, op.form(r, r.rcv.ID))
				if rec.Code != http.StatusForbidden {
					t.Fatalf("a user on a receiving endpoint: %d", rec.Code)
				}
				if got, err := r.st.Endpoint(context.Background(), r.rcv.ID); err != nil || got.Config != before || !got.Enabled {
					t.Fatalf("a refused change changed the endpoint: %v", err)
				}
				if rec := r.form(op.target(r.plainID), r.bob, op.form(r, r.plain.ID)); rec.Code >= 400 {
					t.Fatalf("a user without a receiver: %d", rec.Code)
				}
				if rec := r.form(op.target(r.rcvID), r.ann, op.form(r, r.rcv.ID)); rec.Code >= 400 {
					t.Fatalf("an admin: %d", rec.Code)
				}
			})
		}
	}
}

// TestReceiverAdminOnlyAC1UIImport: a user's import replacing a receiving
// endpoint is refused and changes nothing; an admin's goes through.
func TestReceiverAdminOnlyAC1UIImport(t *testing.T) {
	for n, recv := range radmReceivers {
		t.Run(fmt.Sprint(n), func(t *testing.T) { radmUIImport(t, recv) })
	}
}

func radmUIImport(t *testing.T, recv url.Values) {
	r := newRadmWebWith(t, recv)
	file := `{"hookwitness":2,"endpoints":[{"path":"/rcv","default":{"status":204},"forward":{"url":"` + recv.Get("url") + `"},"rules":[],"checks":[],"vars":[],"schemas":[],"secrets":[]}]}`
	f := url.Values{"op": {"import"}, "text": {file}, "path_0": {"/rcv"}, "replace_0": {"on"}}
	before := r.config(r.rcv.ID)
	rec := r.form("/admin/import", r.bob, f)
	if rec.Code == http.StatusSeeOther || !strings.Contains(strings.ToLower(rec.Body.String()), "only an admin") {
		t.Fatalf("a user's import: %d", rec.Code)
	}
	if r.config(r.rcv.ID) != before {
		t.Fatal("a refused import changed the endpoint")
	}
	if rec := r.form("/admin/import", r.ann, f); rec.Code != http.StatusSeeOther {
		t.Fatalf("an admin's import: %d", rec.Code)
	}
}

// radmTag returns the first start tag in page that starts at or after the
// first occurrence of marker and contains tagStart, or "".
func radmTag(page, marker, tagStart string) string {
	i := strings.Index(page, marker)
	if i < 0 {
		return ""
	}
	rest := page[i:]
	j := strings.Index(rest, tagStart)
	if j < 0 {
		return ""
	}
	k := strings.Index(rest[j:], ">")
	if k < 0 {
		return ""
	}
	return rest[j : j+k+1]
}

// radmRow is the list page's table row for path.
func radmRow(t *testing.T, page, path string) string {
	t.Helper()
	for _, row := range strings.Split(page, "<tr") {
		if strings.Contains(row, ">"+path+"<") {
			return row
		}
	}
	t.Fatalf("no row for %s", path)
	return ""
}

// TestReceiverAdminOnlyAC1UIDisabledControls: a user sees an endpoint with a
// receiver with its controls disabled (the switch, Delete, the Retention link
// gone, the behaviour page's New and Edit controls and Reset counter) and a
// line that says why; an admin, and a user on an endpoint without a receiver,
// see them enabled.
func TestReceiverAdminOnlyAC1UIDisabledControls(t *testing.T) {
	r := newRadmWeb(t)
	list := func(cookie string) string { return r.req("GET", "/admin/", cookie, "", nil).Body.String() }
	for who, cookie := range map[string]string{"user": r.bob, "admin": r.ann} {
		page := list(cookie)
		row, plain := radmRow(t, page, "/rcv"), radmRow(t, page, "/plain")
		sw, del := radmTag(row, `/switch"`, "<button"), radmTag(row, `/delete"`, "<button")
		for name, tag := range map[string]string{"switch": sw, "delete": del} {
			if tag == "" {
				t.Fatalf("%s: no %s button in the receiving endpoint's row", who, name)
			}
			if got := strings.Contains(tag, "disabled"); got != (who == "user") {
				t.Errorf("%s: the %s button disabled=%v: %s", who, name, got, tag)
			}
		}
		// An endpoint without a receiver: always enabled.
		for name, tag := range map[string]string{"switch": radmTag(plain, `/switch"`, "<button"), "delete": radmTag(plain, `/delete"`, "<button")} {
			if tag == "" || strings.Contains(tag, "disabled") {
				t.Errorf("%s: the plain endpoint's %s button: %q", who, name, tag)
			}
		}
	}

	say := func(page string) bool {
		l := strings.ToLower(page)
		return strings.Contains(l, "only an admin can change") && strings.Contains(l, "receiver")
	}
	for tab, edit := range map[string]string{"": "edit=rule-new", "checks": "edit=check-new", "secrets": "edit=secret-new", "default": "edit=default",
		"schemas": "edit=schema-new", "vars": "edit=var-new"} {
		target := "/admin/e/" + r.rcvID + "/behaviour"
		if tab != "" {
			target += "?tab=" + tab
		}
		user := r.req("GET", target, r.bob, "", nil).Body.String()
		if strings.Contains(user, edit) {
			t.Errorf("tab %q: a user still has a link to %s", tab, edit)
		}
		if !say(user) {
			t.Errorf("tab %q: a user is not told why", tab)
		}
		if admin := r.req("GET", target, r.ann, "", nil).Body.String(); !strings.Contains(admin, edit) {
			t.Errorf("tab %q: an admin lost %s", tab, edit)
		}
		if plain := r.req("GET", strings.Replace(target, "/e/"+r.rcvID, "/e/"+r.plainID, 1), r.bob, "", nil).Body.String(); !strings.Contains(plain, edit) {
			t.Errorf("tab %q: a user lost %s on an endpoint without a receiver", tab, edit)
		}
	}
	// The counter's reset button.
	userRules := r.req("GET", "/admin/e/"+r.rcvID+"/behaviour", r.bob, "", nil).Body.String()
	if tag := radmTag(userRules, `value="counter-reset"`, "<button"); tag == "" || !strings.Contains(tag, "disabled") {
		t.Errorf("a user's Reset counter button: %q", tag)
	}
	adminRules := r.req("GET", "/admin/e/"+r.rcvID+"/behaviour", r.ann, "", nil).Body.String()
	if tag := radmTag(adminRules, `value="counter-reset"`, "<button"); tag == "" || strings.Contains(tag, "disabled") {
		t.Errorf("an admin's Reset counter button: %q", tag)
	}
	// The register: no way to the retention dialog for a user, and the line.
	reg := r.req("GET", "/admin/e/"+r.rcvID, r.bob, "", nil).Body.String()
	if strings.Contains(reg, "?retention") || !say(reg) {
		t.Error("a user's register page: retention link or the line")
	}
	if admin := r.req("GET", "/admin/e/"+r.rcvID, r.ann, "", nil).Body.String(); !strings.Contains(admin, "?retention") {
		t.Error("an admin lost the retention link")
	}
	// A user may still clear the requests.
	if tag := radmTag(reg, `/clear"`, "<button"); tag == "" || strings.Contains(tag, "disabled") {
		t.Errorf("a user's Clear button: %q", tag)
	}
}

// radmFormOp is one behaviour-page form post (op) that changes something. It
// runs against an endpoint seeded by radmSeed.
type radmFormOp struct {
	name       string
	form       func(r radmWeb, ep int64) url.Values
	receiverOp bool // sets or removes a receiver: a user may not on any endpoint
}

// radmFwd is "on" where the endpoint has a receiver, so a rule's forward
// switch is only asked for where it is valid.
func radmFwd(r radmWeb, ep int64) []string {
	if strings.Contains(r.config(ep), "\"url\"") {
		return []string{"on"}
	}
	return []string{}
}

func radmFormOps() []radmFormOp {
	v := func(r radmWeb, ep int64, f url.Values) url.Values { f.Set("v", r.version(ep)); return f }
	rule := func(i, status string, fwd bool) func(r radmWeb, ep int64) url.Values {
		return func(r radmWeb, ep int64) url.Values {
			f := url.Values{"op": {"rule-save"}, "i": {i}, "when": {"every"}, "n": {"4"}, "do": {"reply"}, "status": {status}}
			if fwd {
				f["forward"] = radmFwd(r, ep)
			}
			return v(r, ep, f)
		}
	}
	plain := func(f url.Values) func(r radmWeb, ep int64) url.Values {
		return func(r radmWeb, ep int64) url.Values { return v(r, ep, f) }
	}
	return []radmFormOp{
		{name: "rule new", form: rule("new", "500", false)},
		{name: "rule new with forward switch", form: rule("new", "500", true)},
		{name: "rule edit", form: rule("0", "502", false)},
		{name: "rule edit forward switch", form: rule("0", "503", true)},
		{name: "rule up", form: plain(url.Values{"op": {"rule-up"}, "i": {"1"}})},
		{name: "rule down", form: plain(url.Values{"op": {"rule-down"}, "i": {"0"}})},
		{name: "rule delete", form: plain(url.Values{"op": {"rule-del"}, "i": {"0"}})},
		{name: "check new", form: plain(url.Values{"op": {"check-save"}, "i": {"new"}, "header": {"X-Env"}, "match": {"present"}})},
		{name: "check edit", form: plain(url.Values{"op": {"check-save"}, "i": {"0"}, "header": {"X-Other"}, "match": {"present"}})},
		{name: "check delete", form: plain(url.Values{"op": {"check-del"}, "i": {"0"}})},
		{name: "required header new", form: plain(url.Values{"op": {"check-save"}, "i": {"new"}, "kind": {"header"}, "header": {"X-Req"}, "match": {"present"}})},
		{name: "event", form: plain(url.Values{"op": {"event"}, "preset": {"custom"}, "event_from": {"header"}, "event_key": {"X-Event-Id"}})},
		{name: "secret new", form: plain(url.Values{"op": {"secret-save"}, "i": {"new"}, "name": {"NEWKEY"}, "secret_kind": {"key"}, "value": {"whsec_test_new_1"}})},
		{name: "secret replace", form: plain(url.Values{"op": {"secret-save"}, "i": {"0"}, "value": {"whsec_test_new_2"}})},
		{name: "secret delete", form: plain(url.Values{"op": {"secret-del"}, "i": {"0"}})},
		{name: "schema new", form: plain(url.Values{"op": {"schema-save"}, "i": {"new"}, "name": {"Other"}, "text": {"{\"type\":\"object\"}"}})},
		{name: "schema edit", form: plain(url.Values{"op": {"schema-save"}, "i": {"0"}, "name": {"Body"}, "text": {"{\"type\":\"array\"}"}})},
		{name: "schema delete", form: plain(url.Values{"op": {"schema-del"}, "i": {"0"}})},
		{name: "variable edit", form: plain(url.Values{"op": {"var-save"}, "i": {"0"}, "name": {"TOKEN"}, "value": {"y"}})},
		{name: "variable delete", form: plain(url.Values{"op": {"var-del"}, "i": {"0"}})},
		{name: "default reply", form: plain(url.Values{"op": {"default"}, "status": {"201"}})},
		{name: "receiver set", receiverOp: true, form: plain(url.Values{"op": {"receiver"}, "url": {"https://changed.example.net/in"}})},
		{name: "receiver remove", receiverOp: true, form: plain(url.Values{"op": {"receiver-del"}})},
	}
}

// radmSeed gives the endpoint two rules (the first with the forward switch
// where it has a receiver), a check, a secret, a schema and a variable, by the
// admin, so every edit and delete above has something to act on.
func radmSeed(t *testing.T, r radmWeb, ep int64, reg string) {
	t.Helper()
	for _, f := range []url.Values{
		{"op": {"rule-save"}, "i": {"new"}, "when": {"every"}, "n": {"2"}, "do": {"reply"}, "status": {"500"}, "forward": radmFwd(r, ep)},
		{"op": {"rule-save"}, "i": {"new"}, "when": {"every"}, "n": {"3"}, "do": {"reply"}, "status": {"501"}},
		{"op": {"check-save"}, "i": {"new"}, "header": {"X-Seed"}, "match": {"present"}},
		{"op": {"secret-save"}, "i": {"new"}, "name": {"SEED"}, "secret_kind": {"key"}, "value": {"whsec_test_seed_1"}},
		{"op": {"schema-save"}, "i": {"new"}, "name": {"Body"}, "text": {"{\"type\":\"object\"}"}},
		{"op": {"var-save"}, "i": {"new"}, "name": {"TOKEN"}, "value": {"x"}},
	} {
		f.Set("v", r.version(ep))
		if rec := r.form("/admin/e/"+reg+"/behaviour", r.ann, f); rec.Code != http.StatusSeeOther {
			t.Fatalf("seed %s: %d %s", f.Get("op"), rec.Code, rec.Body.String())
		}
	}
}

// TestReceiverAdminOnlyAC1UIBehaviourForms is AC-1 for every form of the
// behaviour page that changes the configuration (rules and their forward
// switch, checks, required headers, the event order, secrets, schemas,
// variables, the default reply, the receiver itself), posted by hand as a
// crafted request: a user's post on an endpoint with a receiver is 403 and
// stores nothing; an admin's goes through; a user on an endpoint without a
// receiver is unchanged (except setting a receiver, which stays admin-only).
func TestReceiverAdminOnlyAC1UIBehaviourForms(t *testing.T) {
	for _, op := range radmFormOps() {
		for n, recv := range radmReceivers {
			t.Run(fmt.Sprintf("%s/%d", op.name, n), func(t *testing.T) {
				r := newRadmWebWith(t, recv)
				radmSeed(t, r, r.rcv.ID, r.rcvID)
				radmSeed(t, r, r.plain.ID, r.plainID)
				target := func(reg string) string { return "/admin/e/" + reg + "/behaviour" }
				before := r.config(r.rcv.ID)
				if rec := r.form(target(r.rcvID), r.bob, op.form(r, r.rcv.ID)); rec.Code != http.StatusForbidden {
					t.Fatalf("a user on a receiving endpoint: %d", rec.Code)
				}
				if r.config(r.rcv.ID) != before {
					t.Fatal("a refused post changed the stored configuration")
				}
				if !op.receiverOp {
					if rec := r.form(target(r.plainID), r.bob, op.form(r, r.plain.ID)); rec.Code != http.StatusSeeOther {
						t.Fatalf("a user without a receiver: %d %s", rec.Code, rec.Body.String())
					}
				}
				if rec := r.form(target(r.rcvID), r.ann, op.form(r, r.rcv.ID)); rec.Code != http.StatusSeeOther {
					t.Fatalf("an admin: %d %s", rec.Code, rec.Body.String())
				}
				if r.config(r.rcv.ID) == before {
					t.Fatal("an admin's post changed nothing")
				}
			})
		}
	}
}

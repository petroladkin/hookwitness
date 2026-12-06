package repoguard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const radmCode = "receiver_admin_only"

func radmRead(t *testing.T, f string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), f))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// radmSection is the text of the "## " section whose heading matches re.
func radmSection(t *testing.T, doc string, re string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^## (` + re + `)( .*)?$`).FindStringIndex(doc)
	if m == nil {
		t.Fatalf("no section matching %q", re)
	}
	rest := doc[m[1]:]
	if n := strings.Index(rest, "\n## "); n >= 0 {
		rest = rest[:n]
	}
	return rest
}

// radmNear reports whether, within window bytes of some occurrence of the
// code in text, every group of alternatives has a member.
func radmNear(text string, window int, groups ...[]string) bool {
	low := strings.ToLower(text)
	for i := 0; ; {
		j := strings.Index(low[i:], radmCode)
		if j < 0 {
			return false
		}
		at := i + j
		lo, hi := max(0, at-window), min(len(low), at+len(radmCode)+window)
		ctx, ok := strings.ReplaceAll(low[lo:hi], radmCode, ""), true // the code's own words do not count
		for _, g := range groups {
			found := false
			for _, w := range g {
				found = found || strings.Contains(ctx, w)
			}
			ok = ok && found
		}
		if ok {
			return true
		}
		i = at + len(radmCode)
	}
}

// TestReceiverAdminOnlyAC2Docs: the roles section of the page and of
// its Ukrainian twin carry the code next to words that say only an admin
// changes an endpoint with a receiver. AC-2.
func TestReceiverAdminOnlyAC2Docs(t *testing.T) {
	for _, c := range []struct {
		file, heading string
		admin, rcv    []string
	}{
		{"docs/access.md", "Roles", []string{"admin"}, []string{"receiver"}},
		{"docs/uk/access.md", "Ролі", []string{"адмін"}, []string{"приймач", "receiver"}},
	} {
		sec := radmSection(t, radmRead(t, c.file), c.heading)
		if !strings.Contains(sec, radmCode) {
			t.Errorf("%s: the roles section does not carry %s", c.file, radmCode)
			continue
		}
		if !radmNear(sec, 600, c.admin, c.rcv) {
			t.Errorf("%s: %s is not explained near an admin and a receiver term", c.file, radmCode)
		}
	}
}

// TestReceiverAdminOnlyAC2DocsAPI: the API reference gives the code with its
// HTTP status 403 and says what it means. AC-2.
func TestReceiverAdminOnlyAC2DocsAPI(t *testing.T) {
	doc := radmRead(t, "docs/api.md")
	for _, line := range strings.Split(doc, "\n") {
		l := strings.ToLower(line)
		if strings.Contains(l, radmCode) && strings.Contains(l, "403") &&
			strings.Contains(l, "admin") && strings.Count(l, "receiver") >= 2 { // the code itself is one
			return
		}
	}
	t.Error("docs/api.md: no line gives 403, " + radmCode + " and says an admin changes an endpoint with a receiver")
}

// TestReceiverAdminOnlyAC2OpenAPI: the OpenAPI description names the code in
// the error's code description (or enum) and documents 403 on the routes that
// change an endpoint. AC-2.
func TestReceiverAdminOnlyAC2OpenAPI(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(radmRead(t, "internal/api/openapi.json")), &doc); err != nil {
		t.Fatal(err)
	}
	dig := func(v any, keys ...string) any {
		for _, k := range keys {
			m, _ := v.(map[string]any)
			v = m[k]
		}
		return v
	}
	text := func(v any) string { b, _ := json.Marshal(v); return string(b) }

	code := dig(doc, "components", "schemas", "Error", "properties", "error", "properties", "code")
	if !strings.Contains(text(code), radmCode) {
		t.Errorf("the Error schema's code description/enum does not name %s", radmCode)
	}

	// A response, with a $ref to components/responses followed.
	resolve := func(v any) any {
		if ref, _ := dig(v, "$ref").(string); strings.HasPrefix(ref, "#/components/responses/") {
			return dig(doc, "components", "responses", strings.TrimPrefix(ref, "#/components/responses/"))
		}
		return v
	}
	described := false
	for path, method := range map[string]string{"/endpoints/{id}/behaviour": "put", "/setup": "post"} {
		op := dig(doc, "paths", path, method)
		if op == nil {
			t.Errorf("no %s %s in the OpenAPI description", method, path)
			continue
		}
		r403 := resolve(dig(op, "responses", "403"))
		if r403 == nil {
			t.Errorf("%s %s: 403 is not documented", method, path)
			continue
		}
		if strings.Contains(text(r403), radmCode) || strings.Contains(text(dig(op, "description")), radmCode) {
			described = true
		}
	}
	if !described {
		t.Errorf("neither the behaviour PUT nor the setup POST describes %s in its 403", radmCode)
	}
	// The other routes that change an endpoint, where they exist, document 403.
	for _, r := range [][2]string{{"/endpoints/{id}", "patch"}, {"/endpoints/{id}", "delete"},
		{"/endpoints/{id}/secrets/{name}", "put"}, {"/endpoints/{id}/secrets/{name}", "delete"}, {"/endpoints/{id}/reset-counter", "post"}} {
		if op := dig(doc, "paths", r[0], r[1]); op != nil && dig(op, "responses", "403") == nil {
			t.Errorf("%s %s: 403 is not documented", r[1], r[0])
		}
	}
}

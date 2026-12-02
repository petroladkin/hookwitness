package repoguard

import (
	"path/filepath"
	"strings"
	"testing"
)

// item returns the list item of page that starts with prefix.
func item(page, prefix string) string {
	var cur []string
	var found string
	flush := func() {
		if len(cur) > 0 && strings.HasPrefix(cur[0], "- "+prefix) {
			found = strings.Join(cur, " ")
		}
	}
	for _, line := range strings.Split(page, "\n") {
		if strings.HasPrefix(line, "- ") || strings.TrimSpace(line) == "" {
			flush()
			cur = nil
		}
		if strings.TrimSpace(line) != "" {
			cur = append(cur, line)
		}
	}
	flush()
	return found
}

// AC-5: both access pages say what a successful login clears.
func TestDocsAC5LoginLimitSaysWhatSuccessClears(t *testing.T) {
	root := moduleRoot(t)
	en := item(read(t, filepath.Join(root, "docs", "access.md")), "Ten failed logins")
	if !strings.Contains(en, "successful login") || !strings.Contains(en, "clear") {
		t.Errorf("docs/access.md: the login limit item does not say what a successful login clears: %q", en)
	}
	uk := strings.ToLower(item(read(t, filepath.Join(root, "docs", "uk", "access.md")), "Десять невдалих"))
	clears := false
	for _, w := range []string{"очищ", "скида", "знімає", "прибира"} {
		clears = clears || strings.Contains(uk, w)
	}
	if !strings.Contains(uk, "успішн") || !clears {
		t.Errorf("docs/uk/access.md: the login limit item does not say what a successful login clears: %q", uk)
	}
}

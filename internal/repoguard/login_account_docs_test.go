package repoguard

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"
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

// sentencesWith returns the sentences of text that contain any of words.
func sentencesWith(text string, words ...string) []string {
	var out []string
	for _, sen := range strings.FieldsFunc(text, func(r rune) bool { return r == '.' || r == ';' }) {
		for _, w := range words {
			if strings.Contains(sen, w) {
				out = append(out, sen)
				break
			}
		}
	}
	return out
}

func containsAny(s string, words ...string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// negated reports whether sen contains one of the negation words.
func negated(sen string, negations []string) bool {
	for _, w := range strings.FieldsFunc(sen, func(r rune) bool { return !unicode.IsLetter(r) && r != '\'' && r != '’' }) {
		if slices.Contains(negations, w) {
			return true
		}
	}
	return false
}

// checkClears requires a sentence of the item that says a successful login
// clears failures, ties the clearing to the account logged into and to the
// client, and does not promise to clear all failures.
func checkClears(t *testing.T, page, it string, success, clears, account, client, all, negations []string) {
	t.Helper()
	it = strings.ToLower(it)
	if !containsAny(it, success...) {
		t.Errorf("%s: the item does not mention a successful login: %q", page, it)
	}
	if containsAny(it, all...) {
		t.Errorf("%s: the item says a login clears all failures: %q", page, it)
	}
	ok := false
	for _, sen := range sentencesWith(it, clears...) {
		if containsAny(sen, account...) && containsAny(sen, client...) && !negated(sen, negations) {
			ok = true
		}
	}
	if !ok {
		t.Errorf("%s: no sentence says a login clears that client's failures against the account logged into: %q", page, it)
	}
}

// AC-5: both access pages say what a successful login clears: the client's
// failures against the account logged into, not all of them.
func TestDocsAC5LoginLimitSaysWhatSuccessClears(t *testing.T) {
	root := moduleRoot(t)
	en := item(read(t, filepath.Join(root, "docs", "access.md")), "Ten failed logins")
	checkClears(t, "docs/access.md", en,
		[]string{"successful login", "successful sign-in", "successful log in"},
		[]string{"clear"},
		[]string{"that account", "the account", "same account", "account logged", "account you"},
		[]string{"client", "address", "that address"},
		[]string{"all failures", "all the failures", "every failure", "all of the failures", "all failed", "all of them"},
		[]string{"not", "no", "never", "doesn't", "doesn’t", "don't", "isn't", "cannot", "won't", "without", "neither", "nor"})
	uk := item(read(t, filepath.Join(root, "docs", "uk", "access.md")), "Десять невдалих")
	checkClears(t, "docs/uk/access.md", uk,
		[]string{"успішн"},
		[]string{"очищ", "скида", "знімає", "прибира"},
		[]string{"обліков", "акаунт"},
		[]string{"клієнт", "адрес"},
		[]string{"всі помилки", "всі невдачі", "всі невдалі", "усі помилки", "усі невдачі", "усі невдалі", "всіх помилок", "всіх невдач", "усіх невдач", "усіх помилок", "всі спроби", "усі спроби"},
		[]string{"не", "ні", "ніколи", "жодні", "жодних", "жодна", "без"})
}

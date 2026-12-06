package repoguard

import (
	"strings"
	"testing"
)

// sentencesOf splits prose into sentences (and list items) in lower case.
func sentencesOf(page string) []string {
	return strings.FieldsFunc(strings.ToLower(page), func(r rune) bool { return r == '.' || r == ';' || r == '\n' })
}

func anyOf(s string, words ...string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// checkLoopRule asserts that a recorder page states the loop rule (a
// receiver at the admin or at an endpoint that forwards is refused) and the
// two cases it does not catch, and never claims proxies or tunnels are caught.
func checkLoopRule(t *testing.T, page string, admin, refused, proxy, tunnel, namespace, negation, claims []string) {
	t.Helper()
	sens := sentencesOf(page)
	has := func(pred func(string) bool) bool {
		for _, s := range sens {
			if pred(s) {
				return true
			}
		}
		return false
	}
	if !has(func(s string) bool { return anyOf(s, admin...) && anyOf(s, refused...) }) {
		t.Errorf("no sentence says a receiver at the admin is refused (words %v and %v)", admin, refused)
	}
	if !has(func(s string) bool { return anyOf(s, proxy...) && anyOf(s, negation...) }) {
		t.Errorf("no sentence says a proxy is not caught")
	}
	if !has(func(s string) bool { return anyOf(s, tunnel...) && anyOf(s, negation...) }) {
		t.Errorf("no sentence says a tunnel is not caught")
	}
	if !has(func(s string) bool { return anyOf(s, namespace...) && anyOf(s, negation...) }) {
		t.Errorf("no sentence says an address outside the process's network namespace is not caught")
	}
	for _, s := range sens {
		if anyOf(s, proxy...) || anyOf(s, tunnel...) {
			if anyOf(s, claims...) && !anyOf(s, negation...) {
				t.Errorf("a sentence claims a proxy or tunnel is caught: %q", strings.TrimSpace(s))
			}
		}
	}
}

// AC-4: docs/recorder.md describes the loop rule and what is not
// caught.
func TestRecorderLoopRuleDocsAC4English(t *testing.T) {
	checkLoopRule(t, read(t, "../../docs/recorder.md"),
		[]string{"admin"}, []string{"refus", "reject", "not saved", "cannot be saved", "does not save", "will not save"},
		[]string{"proxy", "proxies"}, []string{"tunnel"}, []string{"namespace"},
		[]string{"not ", "never", "cannot", "can't", "no "},
		[]string{"caught", "detect", "recogni", "refused", "stopped"})
}

// AC-4: its Ukrainian twin says the same.
func TestRecorderLoopRuleDocsAC4Ukrainian(t *testing.T) {
	checkLoopRule(t, read(t, "../../docs/uk/recorder.md"),
		[]string{"адмін"}, []string{"відмов", "відхил", "не зберіга", "не можна зберегти", "не буде збережен", "заборон", "відхиля"},
		[]string{"проксі"}, []string{"тунел"}, []string{"простір імен", "просторі імен", "простору імен", "namespace"},
		[]string{"не ", "ніколи", "жодн"},
		[]string{"ловить", "лов", "виявля", "розпізна", "відхиля", "зупиня"})
}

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

// checkLoopRuleMore asserts the rest of the rule: a receiver at an endpoint
// that itself has a receiver (and at the endpoint itself) is refused, and a
// forward that reaches the server's own admin or such an endpoint is
// answered 508 with the kind loop at forward time. Robust to wording: each
// claim is a set of word groups that one sentence must satisfy together.
func checkLoopRuleMore(t *testing.T, page string, endpoint, receiver, refused, owns, itself []string, status string, loop, forwardTime []string) {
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
	// AC-4: an endpoint that already has a receiver is no receiver.
	if !has(func(s string) bool {
		return anyOf(s, endpoint...) && anyOf(s, receiver...) && anyOf(s, refused...) && (anyOf(s, owns...) || strings.Count(s, receiver[0]) >= 2)
	}) {
		t.Errorf("no sentence says a receiver at an endpoint that itself has a receiver is refused (words %v, %v, %v)", endpoint, receiver, refused)
	}
	if !has(func(s string) bool { return anyOf(s, itself...) && anyOf(s, refused...) && anyOf(s, receiver...) }) {
		t.Errorf("no sentence says an endpoint cannot be its own receiver (words %v)", itself)
	}
	// AC-4: at forward time the answer is 508 with kind loop.
	if !has(func(s string) bool { return strings.Contains(s, status) && anyOf(s, loop...) }) {
		t.Errorf("no sentence names the %s answer and the loop kind", status)
	}
	if !has(func(s string) bool { return strings.Contains(s, status) && anyOf(s, forwardTime...) }) {
		t.Errorf("no sentence ties %s to the moment of forwarding (words %v)", status, forwardTime)
	}
}

func TestRecorderLoopRuleDocsAC4EndpointWithReceiverEnglish(t *testing.T) {
	checkLoopRuleMore(t, read(t, "../../docs/recorder.md"),
		[]string{"endpoint"}, []string{"receiver"}, []string{"refus", "reject", "not saved", "cannot be saved", "does not save", "will not save", "not allowed"},
		[]string{"has a", "have a", "with a", "forwards", "already", "that forward"},
		[]string{"itself", "its own"}, "508", []string{"loop"}, []string{"forward", "sent", "send", "dial"})
}

func TestRecorderLoopRuleDocsAC4EndpointWithReceiverUkrainian(t *testing.T) {
	checkLoopRuleMore(t, read(t, "../../docs/uk/recorder.md"),
		[]string{"ендпоінт", "кінцев"}, []string{"отримув"}, []string{"відмов", "відхил", "не зберіга", "не можна зберегти", "не буде збережен", "заборон"},
		[]string{"має", "мають", "вже", "з отримувачем", "пересилає"},
		[]string{"себе", "сам ", "самого", "самому", "саме"}, "508", []string{"loop", "петл", "цикл"}, []string{"пересил", "надсил", "forward", "відправ"})
}

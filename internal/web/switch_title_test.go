package web

import (
	"context"
	"strings"
	"testing"
)

// The switch has one tooltip in every state, and nothing of the template's
// own syntax in its tag.
func TestSwitchFormHasOneTitle(t *testing.T) {
	for _, c := range []struct {
		enabled, locked bool
		want            string
	}{
		{true, false, "On: catching."},
		{false, false, "Off: requests go to Unmatched."},
		{true, true, "Only an admin"},
		{false, true, "Only an admin"},
	} {
		var b strings.Builder
		if err := switchForm("/admin/e/1", "/live", c.enabled, "/admin/", c.locked).Render(context.Background(), &b); err != nil {
			t.Fatal(err)
		}
		_, tag, _ := strings.Cut(b.String(), "<button")
		tag, _, _ = strings.Cut(tag, ">")
		if strings.Count(tag, " title=") != 1 || !strings.Contains(tag, `title="`+c.want) || strings.Contains(tag, " else") {
			t.Errorf("enabled %v, locked %v: <button%s>", c.enabled, c.locked, tag)
		}
	}
}

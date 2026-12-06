package repoguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReceiverAdminOnlyAC2Docs: the roles page, its Ukrainian twin, the API
// reference and the OpenAPI description all name the code a user gets when
// they change an endpoint that has a receiver. AC-2.
func TestReceiverAdminOnlyAC2Docs(t *testing.T) {
	root := repoRoot(t)
	for _, f := range []string{"docs/access.md", "docs/uk/access.md", "docs/api.md", "internal/api/openapi.json"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "receiver_admin_only") {
			t.Errorf("%s does not mention receiver_admin_only", f)
		}
	}
}

package postgres

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// T165 A3: the audit-chain linker must not weaken Postgres durability with
// synchronous_commit=off (or an equivalent SET LOCAL disable).
func TestT165AuditLinkerDoesNotDisableSynchronousCommit(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`(?i)set\s+(local\s+|session\s+)?synchronous_commit|synchronous_commit\s*=\s*off`)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		body, err := os.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if match := pattern.FindString(string(body)); match != "" {
			t.Fatalf("%s weakens audit durability with %q", entry.Name(), match)
		}
	}
}

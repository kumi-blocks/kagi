package object

import "testing"

// TestAConnectionSkipsTheAllowlist needs no database, as it never reads the organization. The e2e covers the other apps.
func TestAConnectionSkipsTheAllowlist(t *testing.T) {
	if tokenError, err := checkKumiAppNetwork(&Application{KumiService: "kura", KumiConnection: true}, "198.51.100.1"); tokenError != nil || err != nil {
		t.Fatalf("a connection = %+v, %v", tokenError, err)
	}
}

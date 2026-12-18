package kumi

import (
	"testing"
	"time"
)

func TestTemporaryPasswordExpiresAtItsTime(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		expiresAt string
		want      bool
	}{
		"no temporary password": {"", false},
		"still valid":           {"2026-12-18T12:00:01Z", false},
		"at its time":           {"2026-12-18T12:00:00Z", true},
		"over":                  {"2026-12-01T00:00:00Z", true},
		"unreadable":            {"tomorrow", true},
	} {
		if got := IsTemporaryPasswordExpired(c.expiresAt, now); got != c.want {
			t.Errorf("%s: expired = %v, want %v", name, got, c.want)
		}
	}
}

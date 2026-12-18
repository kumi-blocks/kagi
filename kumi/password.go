package kumi

import "time"

// IsTemporaryPasswordExpired says the time of a temporary password Kagi issued is over (ADR 29 point A); expiresAt
// is empty for a person without one, and a value Kagi cannot read counts as expired.
func IsTemporaryPasswordExpired(expiresAt string, now time.Time) bool {
	if expiresAt == "" {
		return false
	}
	parsed, err := time.Parse(time.RFC3339, expiresAt)
	return err != nil || !now.Before(parsed)
}

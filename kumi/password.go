package kumi

import "time"

// User properties of a temporary password Kagi issued (ADR 29 point A): until the first change the user signs in
// only before TemporaryPasswordExpiresProperty; the change replaces it with ActivatedProperty.
const (
	TemporaryPasswordExpiresProperty = "kumi_temporary_password_expires_at"
	ActivatedProperty                = "kumi_activated_at"
)

// IsTemporaryPasswordExpired says the user still has the temporary password and its time is over; a value Kagi
// cannot read counts as expired.
func IsTemporaryPasswordExpired(properties map[string]string, now time.Time) bool {
	raw, ok := properties[TemporaryPasswordExpiresProperty]
	if !ok {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339, raw)
	return err != nil || !now.Before(expiresAt)
}

// CompleteTemporaryPassword marks the change of the temporary password and says whether there was one.
func CompleteTemporaryPassword(properties map[string]string, now time.Time) bool {
	if _, ok := properties[TemporaryPasswordExpiresProperty]; !ok {
		return false
	}
	delete(properties, TemporaryPasswordExpiresProperty)
	properties[ActivatedProperty] = now.UTC().Format(time.RFC3339)
	return true
}

package command_test

import (
	"context"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

// TestThePasswordsThePlatformIssuedEnd has a person of each kind in one tenant; only who still has the password the
// platform read changes.
func TestThePasswordsThePlatformIssuedEnd(t *testing.T) {
	env := newInvitationEnv(t)
	now := env.Clock.Now()
	earlier := now.Add(-time.Hour)
	add := func(issuer ids.UUID, temporary bool, enteredAt, cancelledAt *time.Time) ids.UUID {
		id := ids.NewV7()
		user := domain.User{ID: id, TenantID: identitytest.TenantID, Username: id.String(), Enabled: cancelledAt == nil}
		if temporary {
			user.TemporaryPasswordExpiresAt = now.Add(time.Hour)
		}
		env.Directory.Users[id] = user
		env.Store.Credentials[id] = domain.InitialCredential{
			TenantID: identitytest.TenantID, UserID: id, IssuedByTenant: issuer, IssuedAt: earlier, ExpiresAt: now.Add(time.Hour),
			EnteredAt: enteredAt, CancelledAt: cancelledAt,
		}
		return id
	}
	waiting := add(identitytest.PlatformID, true, nil, nil)
	cancelled := add(identitytest.PlatformID, true, nil, &earlier)
	bySSO := add(identitytest.PlatformID, true, &earlier, nil)
	changed := add(identitytest.PlatformID, false, &earlier, nil)
	own := add(identitytest.TenantID, true, nil, nil)
	gone := add(identitytest.PlatformID, true, nil, nil)
	delete(env.Directory.Users, gone)

	retire := func() int {
		t.Helper()
		retired, err := command.NewRetireOnboardingPasswords(env.Deps).Execute(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return retired
	}
	if got := retire(); got != 3 {
		t.Fatalf("retired = %d", got)
	}
	for id, stays := range map[ids.UUID]bool{waiting: false, cancelled: false, bySSO: true, changed: true, own: true} {
		if _, ok := env.Directory.Users[id]; ok != stays {
			t.Errorf("person %s stays = %v, want %v", id, ok, stays)
		}
	}
	if !env.Directory.Users[bySSO].TemporaryPasswordExpiresAt.IsZero() || env.Directory.Users[own].TemporaryPasswordExpiresAt.IsZero() {
		t.Fatalf("people = %+v", env.Directory.Users)
	}
	if env.Store.Credentials[waiting].CancelledAt == nil || !env.Store.Credentials[cancelled].CancelledAt.Equal(earlier) || len(env.Store.Revocations) != 2 {
		t.Fatalf("credentials = %+v, revocations = %+v", env.Store.Credentials, env.Store.Revocations)
	}
	for _, entry := range env.Store.Audit {
		want := domain.ActionOnboardingCancelled
		if entry.TargetID == bySSO.String() {
			want = domain.ActionUserPasswordCleared
		}
		if entry.TenantID != identitytest.TenantID || entry.Action != want || entry.Actor.Subject != domain.SubjectKagi || entry.ByOperator {
			t.Errorf("entry = %+v", entry)
		}
	}
	if len(env.Store.Audit) != 3 {
		t.Fatalf("audit = %+v", env.Store.Audit)
	}
	if got := retire(); got != 0 {
		t.Fatalf("retired again = %d", got)
	}
}

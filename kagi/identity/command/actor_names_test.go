package command_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func addProvisionedTenant(env identitytest.Env, status domain.Status) ids.UUID {
	id, at := ids.NewV7(), env.Clock.Now()
	env.Store.Tenants[id] = domain.Tenant{ID: id, Status: status, ProvisionedAt: &at}
	return id
}

func addPeople(env identitytest.Env, tenantID ids.UUID, count int) {
	for i := range count {
		id := ids.NewV7()
		env.Directory.Users[id] = domain.User{ID: id, TenantID: tenantID, Username: id.String(), DisplayName: fmt.Sprintf("Person %d", i)}
	}
}

func countNames(env identitytest.Env) int {
	total := 0
	for _, names := range env.Store.Names {
		total += len(names)
	}
	return total
}

func TestAnInvitedPersonHasANameUntilTheInvitationIsCancelled(t *testing.T) {
	env := newInvitationEnv(t)
	invitation, err := command.NewInviteFirstAdmin(env.Deps).Execute(platformCtx(), command.InviteFirstAdminInput{
		Actor: operator, TenantID: identitytest.TenantID, Username: "bia", DisplayName: "Bia Lima", Email: biaEmail,
	})
	if err != nil {
		t.Fatal(err)
	}
	if countNames(env) != 0 {
		t.Fatalf("a person who did not accept has a name: %v", env.Store.Names)
	}
	if err = accept(env, readInvitationToken(t, env), biaPassword); err != nil {
		t.Fatal(err)
	}
	names := env.Store.Names[identitytest.TenantID]
	if names[invitation.ID.String()] != "Bia Lima" {
		t.Fatalf("names = %v", names)
	}
	if _, err = cancel(env, invitation.ID); err != nil {
		t.Fatal(err)
	}
	if label, known := names[invitation.ID.String()]; !known || label != "" {
		t.Fatalf("after the cancellation = %q, %v", label, known)
	}
}

func TestANameIsNotKeptWhenTheChangeIsNot(t *testing.T) {
	env := newInvitationEnv(t)
	down := errors.New("down")
	env.Store.FailAudit = func(domain.AuditEntry) error { return down }
	_, err := command.NewCreateUser(env.Deps).Execute(tenantCtx(), command.CreateUserInput{Actor: admin, Username: "caio", DisplayName: "Caio", Password: biaPassword})
	if !errors.Is(err, down) || countNames(env) != 0 {
		t.Fatalf("err = %v, names = %v", err, env.Store.Names)
	}
}

func TestNamesFromBeforeArePublishedALittleAtATimeAndOnce(t *testing.T) {
	env := identitytest.NewEnv()
	big, small, closed := addProvisionedTenant(env, domain.StatusActive), addProvisionedTenant(env, domain.StatusSuspended), addProvisionedTenant(env, domain.StatusClosed)
	addPeople(env, big, 450)
	addPeople(env, small, 3)
	addPeople(env, closed, 5)
	app := domain.BuildM2MApp(small, "erp", "ERP", "", nil)
	env.Directory.Apps[app.Name()] = app

	uc := command.NewPublishActorNames(env.Deps)
	run := func() int {
		t.Helper()
		before := countNames(env)
		if err := uc.Execute(context.Background()); err != nil {
			t.Fatal(err)
		}
		return countNames(env) - before
	}
	if steps := []int{run(), run(), run()}; !slices.Equal(steps, []int{200, 200, 54}) {
		t.Fatalf("published by run = %v", steps)
	}
	if env.Store.Names[small][app.ClientID()] != "ERP" || env.Store.Names[closed] != nil {
		t.Fatalf("names = %v", env.Store.Names)
	}

	addPeople(env, small, 1)
	if n := run(); n != 0 {
		t.Fatalf("a pass started %d names before its time", n)
	}
	env.Clock.Advance(time.Hour)
	if n := run(); n != 1 {
		t.Fatalf("the next pass published %d", n)
	}
}

func TestAPassLeavesTheForgottenOut(t *testing.T) {
	env := identitytest.NewEnv()
	tenant := addProvisionedTenant(env, domain.StatusActive)
	addPeople(env, tenant, 2)
	var forgotten string
	for id := range env.Directory.Users {
		forgotten = id.String()
	}
	env.Store.Names[tenant] = map[string]string{forgotten: ""}
	if err := command.NewPublishActorNames(env.Deps).Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	if names := env.Store.Names[tenant]; len(names) != 2 || names[forgotten] != "" {
		t.Fatalf("names = %v", names)
	}
}

func TestATenantThatFailsDoesNotStopTheOthers(t *testing.T) {
	env := identitytest.NewEnv()
	for range 2 {
		addPeople(env, addProvisionedTenant(env, domain.StatusActive), 1)
	}
	env.Directory.Fail("ListActorNames", errors.New("down"))
	uc := command.NewPublishActorNames(env.Deps)
	for _, want := range []int{1, 2} {
		if err := uc.Execute(context.Background()); err != nil {
			t.Fatal(err)
		}
		if countNames(env) != want {
			t.Fatalf("names = %v, want %d", env.Store.Names, want)
		}
		env.Clock.Advance(time.Minute)
	}
}

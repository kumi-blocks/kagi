package command_test

import (
	"context"
	"slices"
	"testing"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func TestBootstrapAdminCreatesThePlatformOperatorOnce(t *testing.T) {
	env := identitytest.NewEnv()
	provision(t, env, identitytest.PlatformID)
	bootstrap := command.NewBootstrapAdmin(env.Deps)
	in := command.BootstrapAdminInput{Username: "root", Email: "root@example.com", Password: "correct horse battery"}

	for i, want := range []bool{true, false} {
		created, err := bootstrap.Execute(context.Background(), in)
		if err != nil || created != want {
			t.Fatalf("run %d: created = %v, err = %v", i, created, err)
		}
	}
	users, _ := env.Directory.ListUsers(context.Background(), identitytest.PlatformID)
	if len(users) != 1 || !slices.Contains(users[0].EffectiveScopes, "kagi:tenants:invite") || !slices.Contains(users[0].Profiles, domain.ProfileTenantAdmin) {
		t.Fatalf("users = %+v", users)
	}
}

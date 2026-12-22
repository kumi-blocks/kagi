package command_test

import (
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

// TestTheTenantTurnsTheSecondFactorOff follows ADR 32: only a person who proves the second factor turns it off, the
// platform tenant keeps it, and with it off the step-up asks nothing.
func TestTheTenantTurnsTheSecondFactorOff(t *testing.T) {
	env := newEnv()
	uc := command.NewUpdateMFAPolicy(env.Deps)
	off := command.UpdateMFAPolicyInput{Actor: withoutMFA(admin), Policy: domain.MFAPolicyOptional}

	if _, err := uc.Execute(tenantCtx(), off); !errs.HasCode(err, domain.ErrMFARequired) {
		t.Fatalf("without mfa = %v", err)
	}
	app := domain.Actor{Subject: "tid.erp", ClientID: "tid.erp", Channel: domain.ChannelAPI}
	if _, err := uc.Execute(tenantCtx(), command.UpdateMFAPolicyInput{Actor: app, Policy: domain.MFAPolicyOptional}); !errs.HasCode(err, domain.ErrMFARequired) {
		t.Fatalf("an app = %v", err)
	}
	if _, err := uc.Execute(platformCtx(), command.UpdateMFAPolicyInput{Actor: operator, Policy: domain.MFAPolicyOptional}); !errs.HasCode(err, domain.ErrMFAPolicyLocked) {
		t.Fatalf("platform = %v", err)
	}
	off.Actor = admin
	if _, err := uc.Execute(tenantCtx(), off); err != nil {
		t.Fatal(err)
	}
	if env.Directory.MFAPolicies[identitytest.TenantID] != domain.MFAPolicyOptional {
		t.Fatal("policy not saved")
	}
	last := env.Store.Audit[len(env.Store.Audit)-1]
	if last.Action != domain.ActionMFAPolicyUpdated || last.TargetID != "mfa_policy" || last.Result != domain.ResultSuccess {
		t.Fatalf("audit = %+v", last)
	}
	if _, err := command.NewCreateProfile(env.Deps).Execute(tenantCtx(), command.ProfileInput{Actor: withoutMFA(admin), Name: "ops", Scopes: []string{"kura:ledgers:read"}}); err != nil {
		t.Fatalf("the step-up asks nothing with the second factor off: %v", err)
	}
	if _, err := uc.Execute(tenantCtx(), command.UpdateMFAPolicyInput{Actor: withoutMFA(admin), Policy: domain.MFAPolicyRequired}); err != nil {
		t.Fatalf("turning it on = %v", err)
	}
}
